package app

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"norain.local/norain/internal/config"
	"norain.local/norain/internal/nrp"
	"norain.local/norain/internal/platform"
	"norain.local/norain/internal/version"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

//go:embed protocols.json
var matrix []byte

const Version = version.Current
const help = version.Product + ` · 开发预览 / Development Preview
  version | commands | help | gui [--port PORT] [--no-open]
  module list | module enable NAME | module disable NAME   [--home DIR]
  signal send TARGET|self NAME [--payload STR] [--path auto|direct|relay] | signal list | signal clear   [--home DIR]
  scan lan --cidr CIDR [--ports LIST] [--allow-public] --yes | scan ports HOST [--ports LIST] [--allow-public] --yes   [--home DIR]
  install [--mode offline|online] [--url HTTPS_URL --sha256 HEX] [--dir DIR] [--no-env] [--autostart] | uninstall [--dir DIR] [--no-env]
  autostart enable|disable|status [--dir DIR] [--home DIR]
  config migrate [--input cfg.toml] --dry-run | config migrate [--input cfg.toml] --out NEW.toml --yes
  proxy forward --profile FILE --pass-env NAME [--ca FILE] [--listen 127.0.0.1:PORT] [--system-proxy --yes]
  route explain HOST:PORT --profile FILE
  network create DEVICE --home NEW_DIR --yes  (server)
  network invite DEVICE --home DIR --listen IP:PORT --endpoint SERVER@HOST:NRP_PORT --out FILE [--ttl SECONDS] --yes
  network members --home DIR [--live] [--json]
  network permissions TARGET --home DIR
  client HUB request manage_members|manage_tcp|manage_udp|manage_tunnel|manage_speedtest --ttl SECONDS --home DIR
  network manage HUB members [rename|remove DEVICE --fingerprint SHA256 [--name NAME] (--dry-run|--yes)] --home DIR
  network manage HUB tcp|udp|tunnel|speedtest [approve|deny|revoke GRANT_ID (--dry-run|--yes)] --home DIR
  network annotate DEVICE --home DIR [--name LABEL] [--note TEXT | --clear-note] [--dry-run | --fingerprint SHA256 --yes]
  network remove DEVICE --home DIR [--dry-run | --fingerprint SHA256 --yes]
  network reinvite RETIRED_ID --home DIR --listen IP:PORT --endpoint SERVER@HOST:NRP_PORT --out FILE [--ttl SECONDS] [--dry-run | --yes]
  network join --home NEW_DIR --input FILE --yes  (client)
  ca init --ca-dir DIR | ca issue DEVICE --ca-dir DIR [--home DIR] | key rotate --ca-dir DIR [--home DIR]
  admin status | admin claim --token T | admin handover DEVICE [--token T]   [--home DIR]
  tun run --home DIR --name NAME --endpoint DEVICE --addresses IP/PREFIX,... --mode MODE --allowed-ips CIDR,... [--routes CIDR,...] [--dns IP,...] [--mtu N] [--apply | --dry-run]
  tun serve --home DIR --name NAME --endpoint DEVICE --addresses IP/PREFIX,... --mode MODE --allowed-ips IP/32,... [--port PORT] [--routes CIDR,...] [--mtu N] [--apply | --dry-run]
  tun restore --home DIR --name NAME [--apply | --dry-run]
  [Linux] MODE=lan|split|global  [serve] IPv4 /32, IPv6 /128
  [Windows] MODE=lan|split  NAME=norain-INSTANCE  --apply requires --dedicated and (run/serve only) --wintun FILE --sha256 HEX
  tun plan --name NAME (--addresses IP/PREFIX[,IP/PREFIX] | --pool CIDR[,CIDR] --peer NAME) --mode lan|split|global [--routes CIDR,...] [--dns IP,...] [--mtu 1280-9000] [--dry-run]
  dns lookup --config FILE --name DOMAIN [--network ip|ip4|ip6] | dns decide --config FILE --target HOST:PORT [--application LABEL]
  dns update --config FILE --candidate FILE | dns rollback --config FILE
  dns import --config FILE --dataset geoip:LABEL|geosite:LABEL --source FILE --sha256 HEX
  hy2 serve|forward --config FILE [--home DIR] [--dry-run]
  proxy forward --protocol direct [--listen 127.0.0.1:PORT]
  proxy forward --protocol auto|hy2|trojan --endpoint HOST:PORT --pass-env NAME [--sni HOST] [--ca FILE] [--fallback-endpoint HOST:PORT] [--server-direct] [--steam-direct] [--system-proxy --yes]
  proxy recover --yes
  proxy forward --protocol hy2 --endpoint HOST:PORT --pass AUTH [--ca FILE] [--allow HOST:PORT] [--listen 127.0.0.1:PORT]
    Standard Hysteria 2 over QUIC for TCP. Legacy private TCP/TLS framing removed. For UDP use hy2 forward.
  netplane inspect | netplane check --cidr CIDR | netplane plan --cidr CIDR [--dns IP] | engines
  check [--config FILE]        校验平台与本地配置，不发包
  config schema | config validate --config FILE | config show --config FILE | config plan --config FILE [--base FILE]
  config get KEY [--config FILE] | config set KEY=VAL [...] --config FILE | config unset KEY [...] --config FILE
  config apply --config FILE | config rollback | config current   [--home DIR] [--op ID]
  protocol list | protocol info NAME | protocol capabilities NAME
  protocol import --format url|mihomo|toml --input FILE|STR
  protocol export --protocol http|https|socks5|tcp --format url|mihomo|toml|standalone --endpoint HOST:PORT [--out PATH]
  proxy forward --protocol nrp --endpoint DEVICE --allow TARGETS --on-failure backup --backup-exit DEVICE [--backup-home DIR] [--fail-after SEC] [--recover-after SEC]
  proxy forward --protocol nrp --endpoint DEVICE[,DEVICE] --allow public|HOST:PORT[,HOST:PORT] [--system-proxy --yes] [--transport tcp|quic|udp|auto] [--udp] [--config FILE] [--bind-interface NAME] [--listen 127.0.0.1:PORT] [--home DIR]
  proxy serve --protocol http|https|socks5|tcp --allow HOST:PORT [--listen 127.0.0.1:PORT] [--udp] [--home DIR]
  proxy test --protocol http|https|socks5|tcp --endpoint HOST:PORT [--target HOST:PORT] [--ca FILE] [--udp]
  proxy status [--home DIR] | monitor status [--home DIR] | block status|enable|disable [--home DIR] | logs [--home DIR]
  monitor overview [--home DIR] [--dry-run] [--accounting both|client|exit]
  --accounting 仅选择显示来源。客户端与出口分别按成功写入统计，不保证应用收到，撤权立即中断，不扣固定值。
  route explain TARGET [--config FILE] [--application LABEL] | debug TARGET [--home DIR]
  speedtest TARGET [--profile latency|quick|standard] [--direction upload|download|both] [--limit-mbps N]
  remote check TARGET [--home DIR] | ssh keygen [--home DIR] | ssh serve --carrier tcp|tls|nlan --listen ADDR --user U --pass P [--psk K] [--enable] | ssh exec ADDR CMD --carrier tcp|tls|nlan|nrp|http|https|socks5 --user U --pass P --host-fp FP
  client TARGET request ACTION [--ttl N] | client requests | client approve|deny|revoke ID   [--home DIR]
  transfer send TARGET SRC DST_REL [--path auto|direct|relay] | transfer get TARGET SRC_REL DST   [--limit-mbps N]
  transfer queue TARGET FILE_OR_DIR [...] [--limit-mbps N] [--path auto|direct|relay]
  transfer inbox [--live] [--home DIR]
  transfer status [--live] [--home DIR] [--dry-run] | transfer pause|resume|cancel|query TASK_ID [--home DIR]
  token status | token serve --enable [--listen 127.0.0.1:PORT] [--quota N]
  lab init --home DIR --yes | identity show | trust list | trust revoke FP | security status   [--home DIR]
  start [--port PORT] [--port-range MIN:MAX] [--bind-interface NAME] [--tcp-exit FILE] [--udp-exit FILE] [--transport tcp|quic|udp|auto] [--no-relay] | status | stop | connect S1@PORT | server list | client list | network peers | network connect C2
  --transport udp 强制 QUIC。应用 UDP 另需 --udp、--udp-exit 和 udp_connect 授权，不回退 TCP
  通用参数 --json --dry-run --version --help`

type Result = map[string]any

func nodeMatchesRole(n *nrp.Node, role string) bool {
	if n == nil || role == "" {
		return false
	}
	wantServer := nrp.InferDeviceRole(role) == "server"
	return n.IsServer() == wantServer
}

func extractHomeArg(args []string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == "--home" && args[i+1] != "" && !strings.HasPrefix(args[i+1], "-") {
			return args[i+1]
		}
	}
	return ""
}

func Execute(role string, args []string) (Result, error) {
	if result, handled, err := networkExtension(role, args); handled {
		return result, err
	}
	opts := map[string]string{}
	flags := map[string]bool{}
	words := []string{}
	for i := 0; i < len(args); i++ {
		k := args[i]
		switch k {
		case "--bind-interface", "--port-range", "--application", "--on-failure", "--backup-exit", "--backup-home", "--fail-after", "--recover-after", "--name", "--note", "--fingerprint", "--fallback-endpoint", "--sni", "--pass-env", "--config", "--home", "--base", "--port", "--op", "--tcp-exit", "--udp-exit", "--transport", "--accounting",
			"--protocol", "--listen", "--allow", "--endpoint", "--target",
			"--user", "--pass", "--cert", "--key", "--ca",
			"--format", "--input", "--out", "--payload",
			"--profile", "--direction", "--path", "--limit-mbps", "--dest-root", "--quota",
			"--dir", "--ttl", "--host", "--ca-dir", "--role", "--token", "--cidr", "--dns", "--mode", "--url", "--sha256", "--ports", "--timeout-ms", "--carrier", "--psk", "--host-fp", "--interval", "--grace", "--max-restarts", "--users-file":
			if i+1 >= len(args) || opts[k] != "" || strings.HasPrefix(args[i+1], "-") || args[i+1] == "" {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			i++
			opts[k] = args[i]
		case "--clear-note", "--steam-direct", "--server-direct", "--system-proxy", "--json", "--yes", "--dry-run", "--help", "--version", "--udp", "--enable", "--no-env", "--no-open", "--autostart", "--allow-public", "--auto-recover", "--read-only", "--tls", "--no-relay", "--live":
			if flags[k] {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			flags[k] = true
		default:
			if strings.HasPrefix(k, "-") {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			words = append(words, k)
		}
	}
	if !slices.Contains(nrp.Roles, role) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	cmd := strings.Join(words, " ")
	if opts["--bind-interface"] != "" && cmd != "start" && cmd != "proxy forward" || opts["--port-range"] != "" && (cmd != "start" || opts["--port"] != "0") {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if hasExitOptions(opts) && cmd != "proxy forward" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if len(words) >= 2 && words[0] == "network" && (words[1] == "manage" || words[1] == "permissions") {
		return runManagement(role, words, opts, flags)
	}
	if len(words) >= 2 && words[0] == "network" && slices.Contains([]string{"members", "annotate", "remove"}, words[1]) {
		return runNetworkMembers(role, words, opts, flags)
	}
	if opts["--name"] != "" || opts["--note"] != "" || opts["--fingerprint"] != "" || flags["--clear-note"] {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if cmd == "config migrate" {
		return runMigration(role, opts, flags)
	}
	if opts["--profile"] != "" && len(words) == 3 && words[0] == "route" && words[1] == "explain" {
		if len(opts) != 1 || len(flags) > 0 && (len(flags) != 1 || !flags["--json"]) {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		return explainProfile(words[2], opts["--profile"])
	}
	if len(words) >= 2 && words[0] == "network" && slices.Contains([]string{"create", "invite", "reinvite", "join"}, words[1]) {
		return runEnrollment(role, words, opts, flags)
	}
	if (opts["--fallback-endpoint"] != "" || opts["--sni"] != "" || opts["--pass-env"] != "" || flags["--steam-direct"] || flags["--server-direct"] || flags["--system-proxy"]) && cmd != "proxy forward" {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if mode := opts["--accounting"]; mode != "" && (!slices.Contains([]string{"proxy status", "monitor status", "monitor overview", "proxy forward"}, cmd) || !slices.Contains([]string{"both", "client", "exit"}, mode)) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	transaction := cmd == "config apply" || cmd == "config rollback" || cmd == "config current"
	configMut := len(words) >= 3 && words[0] == "config" && (words[1] == "get" || words[1] == "set" || words[1] == "unset")
	installCmd := cmd == "install" || cmd == "uninstall"
	autostartCmd := cmd == "autostart enable" || cmd == "autostart disable" || cmd == "autostart status"
	moduleCmd := cmd == "module list" || (len(words) == 3 && words[0] == "module" && (words[1] == "enable" || words[1] == "disable"))
	signalCmd := cmd == "signal list" || cmd == "signal clear" || (len(words) == 4 && words[0] == "signal" && words[1] == "send") || (len(words) >= 3 && words[0] == "signal" && words[1] == "hook")
	scanCmd := cmd == "scan lan" || cmd == "scan discover" || (len(words) == 3 && words[0] == "scan" && words[1] == "ports")
	caKeyCmd := cmd == "ca init" || cmd == "key rotate" || (len(words) == 3 && words[0] == "ca" && words[1] == "issue")
	adminCmd := cmd == "admin status" || cmd == "admin claim" || (len(words) == 3 && words[0] == "admin" && words[1] == "handover")
	netplaneCmd := cmd == "netplane inspect" || cmd == "netplane check" || cmd == "netplane plan"
	enginesCmd := cmd == "engines"
	guiCmd := cmd == "gui"
	network := cmd == "start" || cmd == "stop" || cmd == "status" || cmd == "network peers" || cmd == "server list" || cmd == "client list" || len(words) == 2 && words[0] == "connect" || len(words) == 3 && (words[0] == "network" && words[1] == "connect" || (words[0] == "client" || words[0] == "server") && words[2] == "status")
	clientCtrl := len(words) >= 2 && words[0] == "client" && (words[1] == "requests" || (len(words) == 3 && (words[1] == "approve" || words[1] == "deny" || words[1] == "revoke")) || (len(words) == 4 && words[2] == "request"))
	proxyCmd := cmd == "proxy serve" || cmd == "proxy test" || cmd == "proxy forward" || cmd == "proxy status" || cmd == "monitor status"
	monitorExtraCmd := cmd == "monitor local" || cmd == "monitor flows" || cmd == "monitor metrics" || cmd == "monitor overview"
	langCmd := len(words) >= 1 && len(words) <= 2 && (words[0] == "language" || words[0] == "langurage" || words[0] == "lang")
	peerCmd := cmd == "peer list" || (len(words) == 3 && words[0] == "peer" && (words[1] == "add" || words[1] == "remove"))
	compCmd := len(words) == 2 && words[0] == "completion"
	protoIO := cmd == "protocol import" || cmd == "protocol export"
	debugCmd := len(words) == 2 && words[0] == "debug"
	trustSecCmd := cmd == "security status" || cmd == "trust list" || (len(words) == 3 && words[0] == "trust" && words[1] == "revoke")
	routeCmd := len(words) == 3 && words[0] == "route" && words[1] == "explain"
	if opts["--application"] != "" && !routeCmd {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	blockCmd := cmd == "block status" || cmd == "block enable" || cmd == "block disable" || cmd == "block monitor"
	watchdogCmd := cmd == "watchdog start"
	logsCmd := cmd == "logs"
	remoteCmd := len(words) == 3 && words[0] == "remote" && (words[1] == "check" || words[1] == "desktop" || words[1] == "shell")
	sshCmd := len(words) >= 2 && words[0] == "ssh" && (words[1] == "keygen" || words[1] == "serve" || words[1] == "exec")
	speedCmd := len(words) == 2 && words[0] == "speedtest"
	transferCmd := len(words) >= 4 && words[0] == "transfer" && (words[1] == "send" || words[1] == "get" || words[1] == "queue")
	transferQCmd := cmd == "transfer inbox" || cmd == "transfer status" || (len(words) == 3 && words[0] == "transfer" && (words[1] == "pause" || words[1] == "resume" || words[1] == "cancel" || words[1] == "query"))
	nasCmd := cmd == "nas serve"
	tokenCmd := cmd == "token status" || cmd == "token serve"
	if opts["--op"] != "" && cmd != "config apply" && cmd != "config rollback" && !speedCmd && !transferCmd && !netplaneCmd || opts["--port"] != "" && cmd != "start" && !guiCmd && !remoteCmd && !watchdogCmd || opts["--base"] != "" && cmd != "config plan" ||
		!network && !transaction && !proxyCmd && !monitorExtraCmd && !langCmd && !peerCmd && !debugCmd && !trustSecCmd && !blockCmd && !watchdogCmd && !remoteCmd && !sshCmd && !clientCtrl && !transferCmd && !transferQCmd && !nasCmd && !logsCmd && !guiCmd && !installCmd && !autostartCmd && !caKeyCmd && !adminCmd && !moduleCmd && !signalCmd && !scanCmd && opts["--home"] != "" && cmd != "lab init" && cmd != "identity show" && cmd != "help" && cmd != "commands" && !flags["--help"] ||
		opts["--config"] != "" && !slices.Contains([]string{"check", "config validate", "config show", "config plan", "config apply"}, cmd) && !routeCmd && !configMut && !guiCmd && cmd != "proxy forward" ||
		flags["--yes"] && cmd != "lab init" && !scanCmd && cmd != "proxy recover" && !(cmd == "proxy forward" && flags["--system-proxy"]) ||
		flags["--udp"] && cmd != "proxy forward" && cmd != "proxy serve" && cmd != "proxy test" && cmd != "protocol export" ||
		flags["--enable"] && cmd != "token serve" && !sshCmd ||
		flags["--no-env"] && !installCmd ||
		flags["--autostart"] && cmd != "install" ||
		flags["--allow-public"] && !scanCmd ||
		flags["--auto-recover"] && cmd != "block monitor" ||
		(flags["--read-only"] || flags["--tls"]) && !nasCmd ||
		flags["--no-open"] && !guiCmd ||
		flags["--live"] && cmd != "transfer status" && cmd != "transfer inbox" ||
		(opts["--dir"] != "" && !installCmd && !autostartCmd && !nasCmd) ||
		((opts["--mode"] != "" || opts["--url"] != "" || opts["--sha256"] != "") && cmd != "install") ||
		((opts["--ports"] != "" || opts["--timeout-ms"] != "") && !scanCmd) ||
		((opts["--carrier"] != "" || opts["--psk"] != "" || opts["--host-fp"] != "") && !sshCmd) ||
		((opts["--interval"] != "" || opts["--grace"] != "") && cmd != "block monitor") ||
		(opts["--max-restarts"] != "" && !watchdogCmd) ||
		(opts["--ttl"] != "" && !clientCtrl) ||
		(opts["--host"] != "" && cmd != "start" && !watchdogCmd) ||
		((opts["--tcp-exit"] != "" || opts["--udp-exit"] != "" || flags["--no-relay"]) && cmd != "start") ||
		(opts["--transport"] != "" && (cmd != "start" && cmd != "proxy forward" || !slices.Contains([]string{"tcp", "quic", "udp", "auto"}, opts["--transport"]))) ||
		(opts["--ca-dir"] != "" && !caKeyCmd) ||
		(opts["--role"] != "" && !(len(words) == 3 && words[0] == "ca" && words[1] == "issue")) ||
		(opts["--token"] != "" && !adminCmd) ||
		((opts["--cidr"] != "" || opts["--dns"] != "") && !netplaneCmd && !scanCmd) ||
		(opts["--protocol"] != "" && cmd != "proxy serve" && cmd != "proxy test" && cmd != "proxy forward" && cmd != "protocol export") ||
		(opts["--listen"] != "" && cmd != "proxy serve" && cmd != "proxy forward" && cmd != "token serve" && !sshCmd && !nasCmd) ||
		(opts["--allow"] != "" && cmd != "proxy serve" && cmd != "proxy forward" && cmd != "protocol export" && !caKeyCmd && !sshCmd) ||
		(opts["--endpoint"] != "" && cmd != "proxy test" && cmd != "proxy forward" && cmd != "protocol export" && !sshCmd) ||
		(opts["--target"] != "" && cmd != "proxy test" && cmd != "protocol export" && cmd != "block monitor") ||
		((opts["--user"] != "" || opts["--pass"] != "") && cmd != "proxy serve" && cmd != "proxy test" && cmd != "proxy forward" && cmd != "protocol export" && !remoteCmd && !sshCmd && !nasCmd) ||
		((opts["--cert"] != "" || opts["--key"] != "") && cmd != "proxy serve" && !sshCmd && !nasCmd) ||
		(opts["--ca"] != "" && cmd != "proxy test" && cmd != "proxy forward" && cmd != "protocol export" && !sshCmd) ||
		(opts["--format"] != "" && !protoIO) ||
		(opts["--input"] != "" && cmd != "protocol import") ||
		(opts["--out"] != "" && cmd != "protocol export" && !debugCmd) ||
		(opts["--payload"] != "" && cmd != "proxy test" && !signalCmd) ||
		((opts["--profile"] != "" && cmd != "proxy forward" || opts["--direction"] != "") && !speedCmd) ||
		(opts["--limit-mbps"] != "" && !speedCmd && !(transferCmd && (len(words) == 5 || words[1] == "queue"))) ||
		(opts["--path"] != "" && !speedCmd && !transferCmd && !signalCmd) ||
		(opts["--dest-root"] != "" && !transferCmd) ||
		(opts["--users-file"] != "" && !nasCmd) ||
		(opts["--quota"] != "" && cmd != "token serve" && !nasCmd) {
		return nil, errors.New("INVALID_ARGUMENT")
	}
	if flags["--help"] || cmd == "" && !flags["--version"] || cmd == "help" || cmd == "commands" {
		return Result{"help": helpText(opts["--home"])}, nil
	}
	if langCmd {
		return runLanguageCmd(words, opts, flags)
	}
	if flags["--version"] || cmd == "version" {
		return Result{"version": Version, "go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH, "role": role[:1]}, nil
	}
	if transaction {
		home := opts["--home"]
		if home == "" {
			home = filepath.Join(".lab", role)
		}
		n, err := nrp.Load(home)
		if err != nil {
			return nil, err
		}
		if !nodeMatchesRole(n, role) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		action := words[1]
		var values config.Values
		if action == "apply" {
			if opts["--config"] == "" {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			values, err = config.Load(opts["--config"])
			if err != nil {
				return nil, err
			}
		}
		if action == "current" {
			action = "show"
		}
		return n.Configure(action, values, opts["--op"], flags["--dry-run"])
	}
	if network {
		home := opts["--home"]
		if home == "" {
			home = filepath.Join(".lab", role)
		}
		port := 0
		if opts["--port"] != "" {
			var err error
			port, err = strconv.Atoi(opts["--port"])
			if err != nil || port < 0 || port > 65535 {
				return nil, errors.New("INVALID_ARGUMENT")
			}
		}
		req := Result{"action": words[0]}
		switch {
		case words[0] == "connect":
			if _, err := nrp.ParseAddress(words[1]); err != nil {
				return nil, err
			}
			req["locator"] = words[1]
		case len(words) == 2:
			req["action"] = "peers"
		case len(words) == 3:
			target := words[1]
			if words[0] == "network" {
				target = words[2]
			}
			if !nrp.ValidDeviceID(target) || (slices.Contains(nrp.Roles, target) && ((words[0] == "client" && target[0] != 'C') || (words[0] == "server" && target[0] != 'S'))) {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			req["action"] = "probe"
			req["target"] = target
		}
		server := nrp.InferDeviceRole(role) == "server"
		if !server && (flags["--no-relay"] || opts["--tcp-exit"] != "" || opts["--udp-exit"] != "") {
			return nil, errors.New("POLICY_DENIED")
		}
		enableQUIC := opts["--transport"] != "" && opts["--transport"] != "tcp"
		if opts["--udp-exit"] != "" {
			if opts["--transport"] == "tcp" {
				return nil, errors.New("INVALID_ARGUMENT")
			}
			enableQUIC = true
		}
		options := nrp.ServiceOptions{DisableRelay: flags["--no-relay"], EnableQUIC: enableQUIC, PortRange: opts["--port-range"]}
		if options.PortRange != "" {
			if _, _, e := nrp.ParsePortRange(options.PortRange); e != nil {
				return nil, e
			}
		}
		if e := nrp.ValidateOutboundInterface(opts["--bind-interface"]); e != nil {
			return nil, e
		}
		if opts["--bind-interface"] != "" && options.EnableQUIC {
			return nil, errors.New("BOUND_INTERFACE_REQUIRES_TCP")
		}
		if options.EnableQUIC && opts["--tcp-exit"] == "" && opts["--udp-exit"] == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		if path := opts["--udp-exit"]; path != "" {
			var err error
			options.UDPExit, err = nrp.LoadTCPPolicy(path)
			if err != nil {
				return nil, err
			}
		}
		if path := opts["--tcp-exit"]; path != "" {
			var err error
			options.TCPExit, err = nrp.LoadTCPPolicy(path)
			if err != nil {
				return nil, err
			}
		}
		if flags["--dry-run"] {
			result := Result{"applied": false, "action": req["action"], "network_io": false, "port": port}
			if cmd == "start" {
				result["outbound_interface"] = opts["--bind-interface"]
				result["port_range"] = options.PortRange
				result["tcp_exit_enabled"] = options.TCPExit.Allow != nil
				result["udp_exit_enabled"] = options.UDPExit.Allow != nil
				result["quic_enabled"] = options.EnableQUIC
				result["relay_enabled"] = server && !options.DisableRelay
			}
			return result, nil
		}
		n, err := nrp.Load(home)
		if err != nil {
			return nil, err
		}
		if !nodeMatchesRole(n, role) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		if cmd == "start" {
			if err = n.BindOutboundInterface(opts["--bind-interface"]); err != nil {
				return nil, err
			}
			ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
			defer cancel()
			if opts["--port"] == "" {
				port = -1
			}
			err = nrp.ServeHostWithOptions(ctx, n, opts["--host"], port, func(addr nrp.Address) {}, options)
			return Result{"state": "stopped", "device": n.Device}, err
		}
		local, err := nrp.Local(n)
		if err != nil {
			return nil, err
		}
		return nrp.Call(n, local, req)
	}
	switch cmd {
	case "config schema":
		return Result{"fields": slices.Clone(config.Schema), "scope": "client+server", "reload": "next invocation"}, nil
	case "check", "config validate", "config show", "config plan":
		if cmd != "check" && opts["--config"] == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		v, err := config.Load(opts["--config"])
		if err != nil {
			return nil, err
		}
		out := Result{"valid": true, "network_io": false, "role": role[:1], "platform": runtime.GOOS, "arch": runtime.GOARCH, "applied": false}
		if cmd == "config show" {
			out["config"] = v.Public()
		}
		if cmd == "config plan" {
			old, err := config.Load(opts["--base"])
			if err != nil {
				return nil, err
			}
			out["changed"] = v.Diff(old)
		}
		return out, nil
	case "lab init":
		home := opts["--home"]
		if home == "" {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		if _, err := os.Lstat(home); err == nil {
			return nil, errors.New("ALREADY_EXISTS")
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		if flags["--dry-run"] {
			return Result{"devices": slices.Clone(nrp.Roles), "applied": false}, nil
		}
		if !flags["--yes"] {
			return nil, errors.New("CONFIRM_REQUIRED")
		}
		id, err := nrp.Init(home)
		if err != nil {
			return nil, err
		}
		return Result{"devices": slices.Clone(nrp.Roles), "network": id.Network, "valid_hours": 48, "key_storage": nrp.KeyStorage()}, nil
	case "identity show":
		home := opts["--home"]
		if home == "" {
			home = filepath.Join(".lab", role)
		}
		n, err := nrp.Load(home)
		if err != nil {
			return nil, err
		}
		if !nodeMatchesRole(n, role) {
			return nil, errors.New("IDENTITY_MISMATCH")
		}
		return Result{"device": n.Device, "role": n.RoleName(), "network": n.Network, "sha256": n.Fingerprint, "key_storage": nrp.KeyStorage()}, nil
	}
	if cmd == "proxy serve" {
		if err := checkModuleEnabled(role, "proxy", opts); err != nil {
			return nil, err
		}
		return runProxyServe(role, opts, flags)
	}
	if cmd == "proxy test" {
		if err := checkModuleEnabled(role, "proxy", opts); err != nil {
			return nil, err
		}
		return runProxyTest(opts, flags)
	}
	if cmd == "proxy recover" {
		if len(opts) != 0 || flags["--dry-run"] || !flags["--yes"] {
			return nil, errors.New("INVALID_ARGUMENT")
		}
		if e := platform.RecoverProxy(); e != nil {
			return nil, e
		}
		return Result{"state": "restored"}, nil
	}
	if cmd == "proxy forward" {
		return runProxyForward(role, opts, flags)
	}
	if cmd == "proxy status" || cmd == "monitor status" {
		if cmd == "monitor status" {
			if err := checkModuleEnabled(role, "monitor", opts); err != nil {
				return nil, err
			}
		} else if err := checkModuleEnabled(role, "proxy", opts); err != nil {
			return nil, err
		}
		return runProxyMonitorStatus(role, opts)
	}
	if cmd == "protocol import" {
		return runProtocolImport(opts)
	}
	if cmd == "protocol export" {
		return runProtocolExport(opts, flags)
	}
	if moduleCmd {
		return runModuleCmd(role, words, opts, flags)
	}
	if signalCmd {
		return runSignalCmd(role, words, opts, flags)
	}
	if scanCmd {
		if cmd == "scan discover" {
			return runScanDiscover(role, opts, flags)
		}
		return runScanCmd(role, words, opts, flags)
	}
	if peerCmd {
		return runPeerCmd(role, words, opts, flags)
	}
	if compCmd {
		return runCompletion(words[1])
	}
	if configMut {
		return runConfigMutate(words, opts, flags)
	}
	if installCmd {
		return runInstallUninstall(role, cmd, opts, flags)
	}
	if autostartCmd {
		return runAutostart(role, words[1], opts, flags)
	}
	if caKeyCmd {
		return runCAAndKeyRotate(role, cmd, words, opts, flags)
	}
	if adminCmd {
		return runAdminCmd(role, words, opts, flags)
	}
	if netplaneCmd {
		if err := checkModuleEnabled(role, "netplane", opts); err != nil {
			return nil, err
		}
		return runNetplaneCmd(cmd, opts)
	}
	if enginesCmd {
		if err := checkModuleEnabled(role, "sdk", opts); err != nil {
			return nil, err
		}
		return runEnginesCmd()
	}
	if guiCmd {
		if err := checkModuleEnabled(role, "gui", opts); err != nil {
			return nil, err
		}
		return runGUI(role, opts, flags)
	}
	if clientCtrl {
		if err := checkModuleEnabled(role, "mesh", opts); err != nil {
			return nil, err
		}
		return runClientControl(role, words, opts, flags)
	}
	if debugCmd {
		if err := checkModuleEnabled(role, "debug", opts); err != nil {
			return nil, err
		}
		return runDebug(role, words[1], opts, flags)
	}
	if trustSecCmd {
		return runTrustOrSecurity(role, cmd, words, opts, flags)
	}
	if routeCmd {
		return runRouteExplain(role, words[2], opts)
	}
	if monitorExtraCmd {
		if cmd == "monitor overview" {
			if err := checkModuleEnabled(role, "monitor", opts); err != nil {
				return nil, err
			}
			return monitorAccountingOverview(role, opts["--home"], flags["--dry-run"], opts["--accounting"]), nil
		}
		if cmd == "monitor metrics" {
			return runMonitorMetrics(role, opts)
		}
		return runMonitorExtra(role, cmd, opts)
	}
	if watchdogCmd {
		return runWatchdogStart(role, opts, flags)
	}
	if blockCmd {
		if cmd == "block monitor" {
			return runBlockMonitor(role, opts, flags)
		}
		if err := checkModuleEnabled(role, "block", opts); err != nil {
			return nil, err
		}
		if cmd == "block enable" {
			return runBlockToggle(role, true, opts, flags)
		}
		if cmd == "block disable" {
			return runBlockToggle(role, false, opts, flags)
		}
		return runBlockStatus(role, opts, flags["--dry-run"])
	}
	if logsCmd {
		return runLogs(role, opts)
	}
	if remoteCmd {
		if err := checkModuleEnabled(role, "remote", opts); err != nil {
			return nil, err
		}
		if words[1] == "check" {
			return runRemoteCheck(words[2])
		}
		return runRemoteLaunchPreview(words[1], words[2], opts)
	}
	if sshCmd {
		return runSSHCmd(role, words, opts, flags)
	}
	if speedCmd {
		if err := checkModuleEnabled(role, "speedtest", opts); err != nil {
			return nil, err
		}
		return runSpeedtest(role, words[1], opts, flags)
	}
	if transferCmd {
		if err := checkModuleEnabled(role, "transfer", opts); err != nil {
			return nil, err
		}
		return runLiveTransfer(role, words, opts, flags)
	}
	if transferQCmd {
		return runTransferQueueCmd(role, words, opts, flags)
	}
	if nasCmd {
		return runNASCmd(role, opts, flags)
	}
	if tokenCmd {
		return runTokenCmd(cmd, opts, flags)
	}
	if cmd == "protocol list" || len(words) >= 3 && words[0] == "protocol" && (words[1] == "info" || words[1] == "capabilities") {
		var catalog Result
		if err := json.Unmarshal(matrix, &catalog); err != nil {
			return nil, err
		}
		if cmd == "protocol list" {
			return Result{"protocols": catalog}, nil
		}
		name := strings.Join(words[2:], " ")
		entry, ok := catalog[name]
		if ok {
			if words[1] == "capabilities" {
				if m, ok := entry.(map[string]any); ok {
					return Result{"protocol": name, "status": m["status"], "capabilities": m["capabilities"], "transport": m["transport"]}, nil
				}
			}
			return Result{"protocol": entry}, nil
		}
	}
	return nil, errors.New("UNSUPPORTED")
}
func Run(role string, args []string) int {
	if platform.ProxyGuardMain(args) {
		return 0
	}
	return Render(os.Stdout, role, args)
}
func Render(w io.Writer, role string, args []string) int {
	out, err := Execute(role, args)
	code := 0
	if err != nil {
		en := currentLanguage(extractHomeArg(args)) == "en"
		hint := func(zh, eng string) string {
			if en {
				return eng
			}
			return zh
		}
		code = 4
		out = Result{"error": "IO_FAILED", "hint": hint("检查输入文件与目录权限", "Check input file and directory permissions")}
		var invalid config.Invalid
		if errors.As(err, &invalid) {
			out = Result{"error": "INVALID_CONFIG", "field": invalid.Field, "hint": invalid.Reason}
			code = 2
		} else {
			errCode := err.Error()
			for _, issue := range []error{platform.ErrProxyUnconfirmed, platform.ErrProxyExternal, platform.ErrProxyRecovery, platform.ErrProxyPending, platform.ErrProxyBusy, platform.ErrProxyConflict, platform.ErrProxyGuard} {
				if errors.Is(err, issue) {
					errCode = issue.Error()
					break
				}
			}
			if strings.HasPrefix(errCode, "PERSIST_FAILED") {
				errCode = "PERSIST_FAILED"
			}
			switch errCode {
			case "SYSTEM_PROXY_UNCONFIRMED":
				out = Result{"error": errCode, "hint": hint("Windows 未确认使用本次代理，已恢复设置。请改用应用代理", "Windows did not select the requested proxy. Settings restored. Use application proxy mode.")}
			case "SYSTEM_PROXY_CONFLICT", "SYSTEM_PROXY_BUSY":
				code = 3
				out = Result{"error": errCode, "hint": hint("已有代理、PAC 或正在运行的代理会话。请使用应用代理", "Existing system proxy, PAC or active session. Use application proxy mode.")}
			case "SYSTEM_PROXY_PENDING", "SYSTEM_PROXY_RECOVERY":
				out = Result{"error": errCode, "hint": hint("停止代理后运行 norain proxy recover --yes，再检查系统设置", "Stop forwarding and run norain proxy recover --yes, then verify system settings.")}
			case "SYSTEM_PROXY_CHANGED":
				code = 3
				out = Result{"error": errCode, "hint": hint("已保留外部修改。请检查 Windows 代理设置", "External changes preserved. Check Windows proxy settings.")}
			case "SYSTEM_PROXY_GUARD":
				out = Result{"error": errCode, "hint": hint("恢复进程不可用，请检查系统代理设置", "Recovery helper unavailable. Check Windows proxy settings.")}
			case "INVALID_ARGUMENT":
				code = 2
				out = Result{"error": errCode, "hint": hint("运行 commands 查看用法", "Run commands or --help for usage")}
			case "DEDICATED_INSTANCE_REQUIRED":
				code = 3
				out = Result{"error": errCode, "hint": hint("仅限专用隔离实例，默认预览。请查看 tun run --help", "Dedicated isolated instances only. Preview is the default. See tun run --help.")}
			case "TUN_RESTORE_UNCONFIRMED":
				out = Result{"error": errCode, "hint": hint("未收到原进程恢复确认，请核对实例状态", "Cleanup was not acknowledged. Check the owning instance.")}
			case "CONFIRM_REQUIRED":
				code = 3
				out = Result{"error": errCode, "hint": hint("先 --dry-run 预览，再 --yes 确认", "Preview with --dry-run, then confirm with --yes")}
			case "PUBLIC_SCAN_WARNING":
				code = 3
				out = Result{"error": errCode, "warning": hint("安全警告：目标包含公网 IP/网段。未经明确书面授权对公网主机或网段进行扫描可能触犯相关法律法规及服务商条款，请仅对您拥有或已获书面授权的资产执行探测！", "SECURITY WARNING: Target includes public IP/CIDR. Scanning public hosts without explicit written authorization may violate laws and terms of service!"), "hint": hint("如已获明确授权，请显式附加 --allow-public --yes 确认执行", "If explicitly authorized, pass --allow-public --yes to confirm")}
			case "MEMBER_REMOVED":
				code = 3
				out = Result{"error": errCode, "hint": hint("设备已移出。请从建网端重新邀请，使用新目录加入并重新授权", "Device removed. Reinvite it from the coordinator, join in a new home and request fresh grants.")}
			case "INVALID_INVITE", "INVITE_EXPIRED":
				code = 3
				out = Result{"error": errCode, "hint": hint("检查邀请文件、有效期和邀请端是否仍在等待。已使用的邀请不可重复使用。", "Check the invitation file, expiry and listener. Invitations are single-use.")}
			case "ALREADY_EXISTS", "IDENTITY_MISMATCH", "INVALID_CA", "INVALID_TLS_CONFIG":
				out = Result{"error": errCode, "hint": hint("检查节点目录、证书和身份，不覆盖原件", "Check node home, certificate, and identity; existing files preserved")}
			case "KEY_PROTECTION_FAILED", "UNSAFE_KEY_FILE":
				out = Result{"error": errCode, "hint": hint("核对创建身份时的系统账户、私钥格式与权限。旧实验目录请保留，另选新目录初始化。", "Verify OS account, key format, and file permissions.")}
			case "PERSIST_FAILED":
				code = 4
				out = Result{"error": "PERSIST_FAILED", "hint": hint("状态或审计持久化失败，请检查磁盘空间与目录权限", "State or audit persistence failed; check disk and directory permissions")}
			case "QUORUM_UNAVAILABLE":
				code = 4
				out = Result{"error": "QUORUM_UNAVAILABLE", "hint": hint("当前节点未获得网络多数派仲裁，已冻结管理员与租约写操作", "Coordinator quorum unavailable; admin and lease mutations are frozen")}
			case "ALREADY_CLAIMED", "STALE_GENERATION", "INVALID_STATE":
				code = 3
				out = Result{"error": errCode, "hint": hint("管理员、租约代次或任务状态不允许该操作，请刷新状态后重试", "Admin/lease generation or task state rejects this operation; refresh status and retry")}
			case "INVALID_SETTINGS", "OPERATION_CONFLICT", "HISTORY_FULL", "NO_ROLLBACK":
				code = 2
				out = Result{"error": errCode, "hint": hint("核对设备、配置历史和操作 ID，未修改当前设置", "Check device, config history, and operation ID; settings unchanged")}
			case "BUSY":
				code = 5
				out = Result{"error": "BUSY", "hint": hint("当前节点或任务正忙", "Node or task is busy")}
			case "POLICY_DENIED", "GRANT_REQUIRED", "PATH_ESCAPE", "SYMLINK_ESCAPE", "TARGET_EXISTS", "INTEGRITY_MISMATCH", "CANCELLED", "PAUSED":
				code = 3
				out = Result{"error": errCode, "hint": hint("检查节点身份、授权范围、校验摘要或目标路径，未覆盖原件", "Check identity, grant scope, digest, or target path; existing files preserved")}
			case "NOT_RUNNING", "LOCAL_CONFLICT", "INCOMPATIBLE", "TARGET_UNAVAILABLE", "CHANNEL_FAILED", "RESULT_UNKNOWN", "CONTROL_TIMEOUT":
				code = 4
				out = Result{"error": errCode, "hint": hint("检查监听、节点登记、端口、协议版本或查询接收端终态", "Check listener, registration, port, protocol version, or query receiver receipt")}
			case "UNSUPPORTED", "DISABLED", "MODULE_DISABLED":
				code = 5
				out = Result{"error": errCode, "hint": hint("查看 protocol list、module list 或启用对应组件", "Check protocol list, module list, or enable the component")}
			}
		}
	}
	formatted := true
	for _, a := range args {
		if a == "--json" {
			formatted = false
		}
	}
	if formatted && out["help"] != nil {
		fmt.Fprintln(w, out["help"])
		return code
	}
	enc := json.NewEncoder(w)
	if formatted {
		enc.SetIndent("", "  ")
	}
	if enc.Encode(out) != nil {
		return 4
	}
	return code
}
