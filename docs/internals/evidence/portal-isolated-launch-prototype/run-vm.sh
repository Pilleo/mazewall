set -eu
cd "$1"
test "$(id -u)" = 1000
if getent passwd 61297 >/dev/null || getent group 61297 >/dev/null || ps -eo uid= | grep -qw 61297; then exit 1; fi
/usr/bin/javac --release 25 Fixture.java
jdk=$(dirname "$(dirname "$(readlink -f /usr/bin/javac)")")
cc -shared -fPIC -Wall -Wextra -Werror -I"$jdk/include" -I"$jdk/include/linux" fixture.c -o fixture.so
stage=$(sudo -n mktemp -d /run/mazewall-197-probe.XXXXXXXX)
unit="mazewall-${stage##*/}"
cleanup() {
  sudo -n systemctl stop "$unit" 2>/dev/null || :
  sudo -n rm -f -- "$stage/Fixture.class" "$stage/fixture.so" "$stage/probe.py" "$stage/launch.sock"
  sudo -n rmdir -- "$stage"
}
trap cleanup EXIT
sudo -n chmod 0755 "$stage"
sudo -n install -m 0644 Fixture.class fixture.so probe.py "$stage"
sudo -n systemd-run --unit="$unit" -p Type=exec -p "CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_KILL CAP_SYS_PTRACE" -p RuntimeMaxSec=40s -p TimeoutStopSec=5s -p KillMode=control-group -p RemainAfterExit=yes /usr/bin/python3 -I "$stage/probe.py" serve "$stage" 1000
for i in $(seq 1 50); do
  test ! -S "$stage/launch.sock" || break
  sleep .1
done
group=$(systemctl show --value -p ControlGroup "$unit")
test -n "$group"
sudo -n setpriv --reuid=65534 --regid=65534 --clear-groups /usr/bin/python3 -I "$stage/probe.py" negative "$stage" 1000
/usr/bin/python3 -I "$stage/probe.py" broker "$stage" 1000
for i in $(seq 1 50); do
  state=$(systemctl show --value -p SubState "$unit")
  case "$state" in exited|failed) break;; esac
  sleep .1
done
sudo -n journalctl -u "$unit" --no-pager -o cat > service.log
cat service.log
test "$state" = exited
test "$(systemctl show --value -p ExecMainStatus "$unit")" = 0
grep -Fxq WORKER_RETIRED_AFTER_DISCONNECT service.log
sudo -n systemctl stop "$unit"
test ! -e "/sys/fs/cgroup$group"
printf 'OWNED_UNIT_CGROUP_REMOVED %s\n' "$group"
