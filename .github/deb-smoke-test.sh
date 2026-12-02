#!/bin/sh
# Install the .deb in a bare Debian/Ubuntu container and check it works.
# Run by .github/workflows/release.yml, once per suite and architecture:
#
#   docker run --rm -v "$PWD/dist:/dist" -v "$PWD/.github:/ci:ro" \
#       ubuntu:noble sh /ci/deb-smoke-test.sh
#
# No systemd in a container, so this does by hand what the unit does: the state
# directory, the knot user, the working directory. What it covers: the package
# installs with its dependencies (knot among them), the binary runs on this
# suite's glibc, the migrations run on a fresh database and the server answers;
# then a reinstall goes through preinst's backup path, which must leave a copy.
set -eu

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl /dist/*.deb >/dev/null
teleddns-server --version

install -d -o knot -g knot -m 0750 /var/lib/teleddns-server
install -m 0640 -g knot /dev/stdin /etc/teleddns/teleddns-server.yaml <<'EOF'
db_dsn: "sqlite://teleddns.sqlite"
listen_addr: "127.0.0.1:8080"
backend: "log"
EOF

cd /var/lib/teleddns-server
runuser -u knot -- teleddns-server -c /etc/teleddns/teleddns-server.yaml serve &
pid=$!
# Generous: under QEMU the first start (migrations, argon2 for the seeded admin) is slow.
i=0
until body=$(curl -fsS http://127.0.0.1:8080/healthcheck 2>/dev/null); do
	i=$((i + 1))
	[ $i -lt 120 ] || { echo "no answer from /healthcheck" >&2; exit 1; }
	sleep 1
done
echo "healthcheck: $body"
case $body in OK* | WARN*) ;; *) echo "unexpected healthcheck body" >&2; exit 1 ;; esac
kill $pid
wait $pid || true

dpkg -i /dist/*.deb
ls -l /var/lib/teleddns-server/teleddns.sqlite.*.bak
