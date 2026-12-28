#!/usr/bin/env bash
# Run on Linux with CAP_SYS_ADMIN and CAP_NET_ADMIN in a lab environment.
set -euo pipefail
if [[ "${1:-}" != --isolated ]]; then
  exec unshare --net bash "$0" --isolated "$(realpath "${1:-./norain3}")" "$(realpath "${2:-./fixture}")"
fi
bin=$2
fixture=$3
work=$(mktemp -d)
declare -A space proc
cleanup() {
  ret=$?
  if [[ -n "${proc[E]:-}" ]]; then kill -TERM "${proc[E]}" 2>/dev/null || true; fi
  if [[ -n "${proc[client]:-}" ]]; then kill -TERM "${proc[client]}" 2>/dev/null || true; fi
  if [[ $ret != 0 ]]; then
    for n in A B E; do tail -8 "$work/$n.log" 2>/dev/null || true; done
    tail -5 "$work/mihomo.log" 2>/dev/null || true
  fi
  for pid in "${proc[@]}"; do kill -INT "$pid" 2>/dev/null || true; done
  for pid in "${space[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
  if [[ "$work" == /tmp/tmp.* && -d "$work" && -f "$work/.lab" ]]; then
    find "$work" -depth -delete
  fi
}
touch "$work/.lab"
# Network namespaces share the host D-Bus. Never modify its resolver.
printf '#!/bin/sh\nexit 1\n' >"$work/resolvectl"
chmod 700 "$work/resolvectl"
export PATH="$work:$PATH"
trap cleanup EXIT
ns() { local n=$1; shift; nsenter -t "${space[$n]}" -n -- "$@"; }
ctl() { local n=$1; shift; ns "$n" "$bin" -dir "$work/$n" "$@"; }
ip link add brtest type bridge
ip link set brtest up
idx=0
for n in A B E Phone; do
  idx=$((idx+1))
  unshare --net sleep 200 &
  space[$n]=$!
  for _ in {1..50}; do
    if [[ ! /proc/${space[$n]}/ns/net -ef /proc/self/ns/net ]]; then break; fi
    sleep 0.03
  done
  ip link add "port$n" type veth peer name lan netns "${space[$n]}"
  ip link set "port$n" master brtest
  ip link set "port$n" up
  ns "$n" ip link set lo up
  ns "$n" ip link set lan up
  ns "$n" ip addr add "192.0.2.$idx/24" dev lan
  ns "$n" ip -6 addr add "fd66:1::$idx/64" dev lan nodad
  if [[ $n != E ]]; then
    ns "$n" ip route add default via 192.0.2.3
    ns "$n" ip -6 route add default via fd66:1::3
  fi
done
for x in 44 45 46 47; do ns E ip addr add "11.22.33.$x/32" dev lo; done
ns E ip -6 addr add 2600:ab::44/128 dev lo nodad
ns E ip addr add 8.8.8.8/32 dev lo
ns E ip addr add 119.29.29.29/32 dev lo
ns E ip -6 addr add 2400:3200::1/128 dev lo nodad
nsenter -t "${space[E]}" -n -- env NORAIN_NETNS_FIXTURE=yes "$fixture" >"$work/E.log" 2>&1 &
proc[E]=$!
ctl A network create -name A -addr 192.0.2.1:40660 >/dev/null
owner=$(ctl A network list | awk 'NR==1{print substr($1,7)}')
id=$(ctl B network request -name B -addr 192.0.2.2:40660 | awk -F'id=' 'NR==1{print $2}')
ctl A network invite -file "$work/B/B.request" -id "$id" >/dev/null
ctl B network join -file "$work/A/network.nri" -id "$owner" >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/tls.key" -out "$work/tls.crt" -days 1 -subj /CN=lab -addext subjectAltName=IP:192.0.2.1,IP:192.0.2.2 2>/dev/null
printf '{"Bind":"192.0.2.1","Host":"192.0.2.1","HTTPS":8443,"Port":9443,"Cert":"%s/tls.crt","Key":"%s/tls.key"}' "$work" "$work" >"$work/public.json"
for n in A B; do
  nsenter -t "${space[$n]}" -n -- env SSL_CERT_FILE="$work/tls.crt" "$bin" -dir "$work/$n" up -tun >"$work/$n.log" 2>&1 &
  proc[$n]=$!
done
sleep 2
ctl A proxy provide -name TestExit -allow B -iface lan -public "$work/public.json"
jq '.Bind="192.0.2.2"|.Host="192.0.2.2"' "$work/public.json" >"$work/public-b.json"
ctl B proxy provide -name SecondExit -allow A -iface lan -public "$work/public-b.json"
url_b=$(ctl B proxy issue -label second)
for _ in {1..15}; do
  if ctl B proxy list | jq -e '.Exits[0].State=="ready"' >/dev/null; then break; fi
  sleep 1
done
if command -v iptables >/dev/null; then
  ns B iptables -C INPUT -i norain3 -s 10.66.0.1 -d 10.66.0.2 -p tcp --dport 40663 -m comment --comment norain3:norain3 -j ACCEPT
  ns B iptables -C INPUT -i norain3 -s 10.66.0.1 -d 10.66.0.2 -p tcp --dport 1080 -m comment --comment norain3:norain3 -j ACCEPT
  ns B iptables -A INPUT -i norain3 -m conntrack --ctstate NEW -j DROP
fi
ctl B proxy export -exit A -out "$work/internal.json"
jq -e '(.proxies|length)==1 and .proxies[0].udp and .proxies[0].server=="10.66.0.1"' "$work/internal.json"
url=$(ctl A proxy issue -label test)
ns Phone curl --noproxy '*' -fsS --cacert "$work/tls.crt" "$url" -o "$work/node.json"
if grep -Eq 'SecondExit|192\.0\.2\.2|10\.66\.0\.' "$work/node.json"; then exit 1; fi
echo "Two exits active, external client receives only A"
jq -e '(.proxies|length)==1 and .proxies[0].tls and (.proxies[0].udp|not) and .proxies[0].server=="192.0.2.1"' "$work/node.json"
if [[ -n "${MIHOMO_BIN:-}" ]]; then
  # Keep the actual single-node configuration intact and only add a local
  # application entry point in the isolated client namespace.
  jq '. + {"mixed-port":17890,"log-level":"warning","mode":"rule","allow-lan":false}' "$work/node.json" >"$work/config.yaml"
  nsenter -t "${space[Phone]}" -n -- env SSL_CERT_FILE="$work/tls.crt" "$MIHOMO_BIN" -d "$work" -f "$work/config.yaml" >"$work/mihomo.log" 2>&1 &
  proc[client]=$!
  sleep 2
  through_client() { ns Phone curl --noproxy '' -x http://127.0.0.1:17890 -fsS --max-time 6 "http://11.22.33.44:8000/"; }
  test "$(through_client)" = 192.0.2.1
  echo "Mihomo TLS SOCKS5 via A OK"
fi
ctl A proxy revoke -label test
if [[ -n "${proc[client]:-}" ]]; then
  if through_client 2>/dev/null; then echo "cached credentials still accepted"; exit 1; fi
  echo "Cached credentials denied"
  kill -TERM "${proc[client]}"
  wait "${proc[client]}" || true
  unset 'proc[client]'
fi
test "$(ns Phone curl --noproxy '*' -sS --cacert "$work/tls.crt" "$url" -o /dev/null -w '%{http_code}')" = 404
test "$(ns Phone curl --noproxy '*' -sS --cacert "$work/tls.crt" "$url_b" -o /dev/null -w '%{http_code}')" = 200
# Each client's local flows use the other exit. The exit's forwarded
# traffic must use its own physical interface, including UDP DNS.
ctl B proxy use -exit A -family both -mode enhanced -iface lan
await_b_exit() {
  for _ in {1..20}; do
    if ctl A proxy list | jq -e --arg name "$1" 'any(.Exits[]?; .Device=="B" and .Name==$name and .State=="ready")' >/dev/null; then return; fi
    sleep 1
  done
  echo "Timeout discovering B exit $1"; exit 1
}
await_b_exit SecondExit
ctl A proxy use -exit B -family both -mode global -iface lan
cross_fetch() { ns "$1" curl --noproxy '*' -fsS --max-time 6 http://11.22.33.44:8000/; }
test "$(cross_fetch A)" = 192.0.2.2
test "$(cross_fetch B)" = 192.0.2.1
test "$(ns A dig @11.22.33.44 forward.example A +short +time=5 +tries=1)" = 11.22.33.47
grep -q 'DNS 192.0.2.2:' "$work/E.log"
ctl A proxy stop
test "$(cross_fetch B)" = 192.0.2.1
ctl B proxy withdraw
test "$(cross_fetch B)" = 192.0.2.1
ctl B proxy provide -name Concurrent -allow A
await_b_exit Concurrent
ctl A proxy use -exit B -mode global -family 4 -iface lan
test "$(cross_fetch A)" = 192.0.2.2
test "$(cross_fetch B)" = 192.0.2.1
ctl B proxy stop
test "$(cross_fetch A)" = 192.0.2.2
ctl A proxy stop
ctl B proxy withdraw
if command -v iptables >/dev/null; then
  if ns B iptables -S INPUT | grep 'norain3:norain3' | grep -Eq 'dport 1080|-p udp'; then echo 'exit firewall leak';exit 1;fi
  ns B iptables -D INPUT -i norain3 -m conntrack --ctstate NEW -j DROP
  echo "Scoped firewall with inbound default deny and exit cleanup OK"
fi
echo "Mutual exit TCP and UDP, both startup orders, independent stop and withdraw OK"
echo "single-node TLS subscription and revocation OK"
fetch() { ns B curl --noproxy '*' -fsS --max-time 5 "http://$1:8000/"; }
test "$(fetch 11.22.33.44)" = 192.0.2.2
ctl B proxy use -exit A -family both -mode auto -iface lan
test "$(fetch 11.22.33.44)" = 192.0.2.1
test "$(fetch 119.29.29.29)" = 192.0.2.2
test "$(fetch '[2400:3200::1]')" = fd66:1::2
test "$(fetch '[2600:ab::44]')" = fd66:1::1
test "$(fetch 11.22.33.47)" = 192.0.2.1
test "$(ns B dig @11.22.33.44 www.baidu.com A +short +time=4 +tries=1)" = 11.22.33.47
test "$(fetch 11.22.33.47)" = 192.0.2.2
ctl B proxy list | jq -er '.ProxyStats|select(contains("国内域名表"))'
ctl B proxy stop
printf 'IP-CIDR,119.29.29.29/32,PROXY\nIP-CIDR,11.22.33.44/32,REJECT\n' >"$work/auto"
ctl B proxy use -exit A -family both -mode auto -rules "$work/auto" -iface lan
test "$(fetch 119.29.29.29)" = 192.0.2.1
if fetch 11.22.33.44 2>/dev/null; then echo "auto override leaked";exit 1;fi
test "$(fetch '[2400:3200::1]')" = fd66:1::2
ctl B proxy stop
echo "Auto routing verified by IPv4/IPv6 source, DNS, PROXY and REJECT overrides"
ctl B proxy use -exit A -family both -mode global -iface lan
test "$(fetch 11.22.33.44)" = 192.0.2.1
ctl B proxy stop
echo 'IP-CIDR,11.22.33.44/32,A' >"$work/include"
ctl B proxy use -exit A -family both -mode include -rules "$work/include" -iface lan
test "$(fetch 11.22.33.44)" = 192.0.2.1
test "$(fetch 11.22.33.45)" = 192.0.2.2
ctl B proxy stop
echo 'IP-CIDR,11.22.33.45/32,DIRECT' >"$work/exclude"
ctl B proxy use -exit A -family both -mode exclude -rules "$work/exclude" -iface lan
test "$(fetch 11.22.33.44)" = 192.0.2.1
test "$(fetch 11.22.33.45)" = 192.0.2.2
ctl B proxy stop
echo "Global, include and exclude presets OK"
ctl B proxy use -exit A -family 6 -mode global -iface lan
for transport in +tcp +notcp; do
  test "$(ns B dig "$transport" @fd66:6e6f:7261:696e::53 dns.lab.example A +short +time=12 +tries=1)" = 11.22.33.47
done
ctl B proxy stop
echo "IPv6 virtual DNS via backup resolver, TCP and UDP OK"
printf 'DOMAIN,override.lab.example,DIRECT\n' >"$work/B/enhanced-rules.txt"
ctl B proxy use -exit A -family 4 -mode enhanced -iface lan
test "$(fetch 11.22.33.44)" = 192.0.2.1
test "$(ns B curl --noproxy '*' -fsS --max-time 6 -H 'Host: override.lab.example' http://11.22.33.44:8000/)" = 192.0.2.2
ctl B proxy stop
echo "Saved enhanced rules and HTTP Host before routing OK"
printf 'DOMAIN-SUFFIX,lab.example,A\nIP-CIDR,11.22.33.45/32,DIRECT\nIP-CIDR,11.22.33.46/32,REJECT\nIP-CIDR,11.22.33.47/32,DIRECT\nIP-CIDR6,2600:ab::/64,A\nMATCH,A\n' >"$work/policy"
ctl B proxy use -exit A -family both -mode custom -rules "$work/policy" -iface lan
ns B ip route get 11.22.33.44
ns B ip route get 10.66.0.1
test "$(fetch 11.22.33.44)" = 192.0.2.1
test "$(fetch 11.22.33.45)" = 192.0.2.2
if fetch 11.22.33.46 2>/dev/null; then echo "REJECT leaked"; exit 1; fi
test "$(fetch '[2600:ab::44]')" = fd66:1::1
test "$(fetch 11.22.33.47)" = 192.0.2.2
test "$(ns B dig @11.22.33.44 a.lab.example A +short +time=4 +tries=1)" = 11.22.33.47
test "$(fetch 11.22.33.47)" = 192.0.2.1
grep -q 'DNS 192.0.2.1:' "$work/E.log"
echo "IPv4/IPv6 TCP, UDP DNS, DOMAIN-SUFFIX, DIRECT and REJECT OK"
dd if=/dev/urandom of="$work/sample.bin" bs=1M count=3 status=none
job=$(ctl B file send -to A "$work/sample.bin")
for _ in {1..15}; do
  if ctl A file list | jq -e '.[0].State=="pending"' >/dev/null; then break; fi
  sleep 1
done
ctl A file accept "$job" "$work/saved"
for _ in {1..20}; do
  if ctl B file list | jq -e '.[0].State=="completed"' >/dev/null; then break; fi
  sleep 1
done
cmp "$work/sample.bin" "$work/saved/Norain-$job/sample.bin"
echo "3 MiB random file verified with TUN proxy active"
ctl A proxy withdraw
sleep 3
if fetch 11.22.33.44 2>/dev/null; then echo "exit failure leaked"; exit 1; fi
ctl B proxy list | jq -r .ProxyStats
ctl B proxy stop
test "$(fetch 11.22.33.44)" = 192.0.2.2
ns B ping -c 2 -I norain3 10.66.0.1 | tail -2
if ns B ip rule show | grep -q 40663; then exit 1; fi
if ns B ip -6 rule show | grep -q 40663; then exit 1; fi
echo "System routes restored; mesh still online"
ctl A proxy provide -name TestExit -allow B -iface lan
ctl B network leave
sleep 3
test "$(ctl A network list | wc -l)" = 2
test "$(ctl B network list | wc -l)" = 2
wait "${proc[B]}"
unset 'proc[B]'
ctl A network invite -file "$work/B/B.request" -id "$id" >/dev/null
ctl B network join -file "$work/A/network.nri" -id "$owner" >/dev/null
sleep 3
test "$(ctl A proxy list | jq .Port)" = 0
echo "Signed self-removal, rejoin and grant reset OK"
