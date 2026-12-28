#!/usr/bin/env bash
# Run as root on a Linux test host. All links, routes and TUNs live in
# ephemeral network namespaces, including the software bridge.
set -euo pipefail
if [[ "${1:-}" != --isolated ]]; then
  exec unshare --net bash "$0" --isolated "$(realpath "${1:-./norain3}")"
fi
bin=$2
work=$(mktemp -d)
touch "$work/.norain-lab"
declare -A space proc
cleanup() {
  for pid in "${proc[@]}"; do kill -INT "$pid" 2>/dev/null || true; done
  for pid in "${space[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
  if [[ "$work" == /tmp/tmp.* && -f "$work/.norain-lab" ]]; then
    find "$work" -depth -delete
  fi
}
trap cleanup EXIT
ns() { local n=$1; shift; nsenter -t "${space[$n]}" -n -- "$@"; }
manage() { local n=$1; shift; "$bin" -dir "$work/$n" network "$@"; }
start() {
  local n=$1
  nsenter -t "${space[$n]}" -n -- "$bin" -dir "$work/$n" up -tun -family "$2" >"$work/$n.log" 2>&1 &
  proc[$n]=$!
}
stop() {
  kill -INT "${proc[$1]}"
  wait "${proc[$1]}"
  unset 'proc[$1]'
}
check() {
  local n=$1 dest=10.66.0.$2
  for i in {1..20}; do
    if ns "$n" ping -I norain3 -c 1 -W 1 "$dest" >/dev/null 2>&1; then
      echo "$n -> $dest"
      ns "$n" ping -I norain3 -c 3 -i 0.2 -W 1 -s 1252 -M do "$dest" | tail -2
      return
    fi
    sleep 0.3
  done
  tail -8 "$work/$n.log"
  return 1
}
ip link add brtest type bridge
ip link set brtest up
idx=0
for n in A B C; do
  idx=$((idx+1))
  unshare --net sleep 180 &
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
  if [[ $n == A ]]; then
    manage A create -name A -addr 192.0.2.1:40660 >/dev/null
    owner=$(manage A list | awk 'NR==1 {print substr($1,7)}')
  else
    id=$(manage "$n" request -name "$n" -addr "192.0.2.$idx:40660" | awk -F'id=' 'NR==1 {print $2}')
    manage A invite -file "$work/$n/$n.request" -id "$id" >/dev/null
    manage "$n" join -file "$work/A/network.nri" -id "$owner" >/dev/null
  fi
done
manage B join -file "$work/A/network.nri" -id "$owner" >/dev/null
for n in A B C; do start "$n" 4; done
check A 2
check B 1
check A 3
check C 1
check B 3
check C 2
for n in A B C; do ns "$n" ip -brief addr show norain3; done
stop A
echo "Owner offline"
check B 3
check C 2
stop B
stop C
echo "Restart both peers without owner, IPv6 data plane"
start B 6
start C 6
check B 3
check C 2
sleep 1
grep 'path=direct/udp6/' "$work/B.log" | tail -1
filecmd() { local n=$1; shift; ns "$n" "$bin" -dir "$work/$n" file "$@"; }
mkdir -p "$work/set/sub" "$work/set/empty"
dd if=/dev/urandom of="$work/set/sub/blob" bs=1M count=16 status=none
echo example >"$work/extra.txt"
job=$(filecmd B send -to C "$work/set" "$work/extra.txt")
for _ in {1..30}; do
  if filecmd C list | jq -e '.[0].State=="pending"' >/dev/null; then break; fi
  sleep 0.2
done
filecmd C accept "$job" "$work/received"
for _ in {1..80}; do
  offset=$(filecmd C list | jq -r '.[0].Done')
  if (( offset > 0 )); then break; fi
  sleep 0.05
done
echo "Committed $offset bytes before IPv6 change"
(( offset > 0 && offset < 16777216 ))
echo "Replace B's IPv6 address while both nodes stay up"
ns B ip -6 addr del fd66:1::2/64 dev lan
sleep 2
ns B ip -6 addr add fd66:1::22/64 dev lan nodad
check B 3
check C 2
ns B ip -brief addr show lan
ns B ip -brief addr show norain3
for _ in {1..90}; do
  if filecmd B list | jq -e '.[0].State=="completed"' >/dev/null; then break; fi
  sleep 1
done
filecmd B list | jq -e '.[0].State=="completed"'
diff -r "$work/set" "$work/received/Norain-$job/set"
cmp "$work/extra.txt" "$work/received/Norain-$job/extra.txt"
echo "Folder, empty directory and additional file verified across IPv6 change"
stop B
stop C
echo "LAN TUN acceptance passed"
