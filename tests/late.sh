#!/usr/bin/env bash
# Run on Linux with CAP_SYS_ADMIN and CAP_NET_ADMIN in a lab environment.
set -euo pipefail
if [[ "${1:-}" != --isolated ]]; then
  exec unshare --net bash "$0" --isolated "$(realpath "${1:-./norain3}")"
fi
bin=$2

work=$(mktemp -d)
declare -A space proc
cleanup() {
  ret=$?
  if [[ $ret != 0 ]]; then
    for n in A B Phone; do tail -8 "$work/$n.log" 2>/dev/null || true; done
  fi
  for pid in "${proc[@]}"; do kill -INT "$pid" 2>/dev/null || true; done
  for pid in "${space[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
  if [[ "$work" == /tmp/tmp.* && -d "$work" && -f "$work/.lab" ]]; then
    find "$work" -depth -delete
  fi
}
touch "$work/.lab"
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
ctl A network create -name A -addr 192.0.2.1:40660 >/dev/null
owner=$(ctl A network list | awk 'NR==1{print substr($1,7)}')
id=$(ctl B network request -name B -addr 192.0.2.2:40660 | awk -F'id=' 'NR==1{print $2}')
ctl A network invite -file "$work/B/B.request" -id "$id" >/dev/null
late=$(ctl Phone network request -name Late | awk -F'id=' 'NR==1{print $2}')
ctl A network invite -file "$work/Phone/Late.request" -id "$late" >/dev/null
for n in B Phone; do ctl "$n" network join -file "$work/A/network.nri" -id "$owner" >/dev/null; done
launch() {
  local n=$1
  shift
  nsenter -t "${space[$n]}" -n -- "$bin" -dir "$work/$n" up -tun -family 4 "$@" >"$work/$n.log" 2>&1 &
  proc[$n]=$!
}
launch A
launch B -stun 192.0.2.2:40661 -relay 192.0.2.2:40662
sleep 2
ctl A proxy provide -name TestExit -allow B -iface lan
ready() { ctl B proxy list | jq -e 'any(.Exits[]?; .Device=="A" and .State=="ready")' >/dev/null; }
late_direct() { ctl B proxy list | jq -e 'any(.Peers[]?; .Name=="Late" and (.Path|startswith("direct")))' >/dev/null; }
member_ip=192.0.2.4
hot() { ns B ip -4 rule show | awk -v addr="$member_ip" '$1=="17998:" && $5==addr && $7=="main" {found=1} END {exit !found}'; }
ping_late() { ns B ping -c 1 -W 2 10.66.0.3 >/dev/null; }
await_check() {
  for _ in {1..26}; do if "$@"; then return; fi; sleep 1; done
  echo "timeout waiting for $*"; ns B ip rule show
  ctl B proxy list | jq '{BypassError, paths: [.Peers[] | {Name,Path,Underlay}]}'
  exit 1
}
await_check ready
ctl B proxy use -exit A -mode global -iface lan
if hot; then exit 1; fi
launch Phone
await_check late_direct
await_check hot
ns B ping -c 2 -W 2 10.66.0.3 | tail -2
echo "Late member reached after capture started, direct ICE and new route OK"
kill -INT "${proc[Phone]}"
wait "${proc[Phone]}" || true
unset 'proc[Phone]'
no_hot() { ! hot; }
await_check no_hot
ns Phone ip addr del 192.0.2.4/24 dev lan
ns Phone ip addr add 192.0.2.14/24 dev lan
launch Phone
await_check late_direct
member_ip=192.0.2.14
await_check hot
await_check ping_late
echo "New underlay installed and stale route removed without restarting proxy"
ctl B proxy stop
if hot; then exit 1; fi
for mode in auto enhanced include exclude custom; do
  echo 'IP-CIDR,10.66.0.0/24,PROXY' >"$work/rules"
  case $mode in
    exclude) echo 'IP-CIDR,10.66.0.0/24,REJECT' >"$work/rules";;
    custom) echo 'MATCH,REJECT' >"$work/rules";;
  esac
  ctl B proxy use -exit A -mode "$mode" -iface lan -rules "$work/rules"
  await_check hot
  ns B ping -c 1 -W 2 10.66.0.3 >/dev/null
  ctl B proxy stop
  if hot; then exit 1; fi
  echo "$mode mesh OK, bypass removed on stop"
done
