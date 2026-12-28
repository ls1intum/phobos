#!/usr/bin/env bash
# Proves the connect guard the run-phase image compiled: that an unprivileged process can
# install its seccomp user-notification filter under the image's default seccomp profile, and
# that the shipped binary enforces the [connect] allow-list by host and port. An allow-listed
# IP and port is reached and works, a port the list does not name is refused, and a
# UNIX-domain connect is refused rather than made outside the sandbox.
#
# This exercises the guard binary the image ships (/var/tmp/opt/core/phobos-seccomp-networksystem),
# which is what the network layer runs, so it is the in-container counterpart of the
# host-side protecter/test/integration/seccomp_networksystem.sh. It needs the run-phase image and an ordinary container:
# no --privileged, no --cap-add, no --security-opt.
set -uo pipefail

HERE="$(cd -- "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=../../harness.sh
source "${HERE}/../../harness.sh" || { echo "cannot source the harness beside ${HERE}" >&2; exit 1; }

CORE="${PHOBOS_HOME:-/var/tmp/opt/core}"
GUARD="${CORE}/phobos-seccomp-networksystem"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [[ ! -x "$GUARD" ]]; then
  bad "the image ships the connect guard" "no executable at ${GUARD}"
  finish
fi

cat > "$WORK/probe.c" <<'C'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
/* The statuses the probe ends with, which the suite reads: the call was refused, the message
 * could not be sent, the reply was not the expected one, or it was called the wrong way. */
enum probe_status { PROBE_USAGE = 2, PROBE_REFUSED = 10, PROBE_SEND_FAILED = 11, PROBE_REPLY_WRONG = 12 };
/* The length of the "ping" the probe sends and the "pong" it expects back. */
enum { MESSAGE_LENGTH = sizeof("ping") - 1 };
int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "unix") == 0) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un address;
        memset(&address, 0, sizeof(address));
        address.sun_family = AF_UNIX;
        snprintf(address.sun_path, sizeof(address.sun_path), "%s", argv[2]);
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
            fprintf(stderr, "connect: %s\n", strerror(errno));
            return PROBE_REFUSED;
        }
        printf("UNIX-OK\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "raw") == 0) {
        int fd = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
        if (fd < 0) { fprintf(stderr, "socket: %s\n", strerror(errno)); return PROBE_REFUSED; }
        printf("RAW-OK\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "ping") == 0) {
        int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
        if (fd < 0) { fprintf(stderr, "socket: %s\n", strerror(errno)); return PROBE_REFUSED; }
        printf("PING-OK\n");
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "setsid") == 0) {
        if (setsid() == (pid_t)-1) { fprintf(stderr, "setsid: %s\n", strerror(errno)); return PROBE_REFUSED; }
        printf("SETSID-OK\n");
        return 0;
    }
    if (argc >= 4 && strcmp(argv[1], "cudp") == 0) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in address;
        memset(&address, 0, sizeof(address));
        address.sin_family = AF_INET;
        address.sin_port = htons((unsigned short)atoi(argv[3]));
        inet_pton(AF_INET, argv[2], &address.sin_addr);
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
            fprintf(stderr, "connect: %s\n", strerror(errno));
            return PROBE_REFUSED;
        }
        if (send(fd, "x", 1, 0) < 0) {
            fprintf(stderr, "send: %s\n", strerror(errno));
            return PROBE_SEND_FAILED;
        }
        printf("CUDP-OK\n");
        return 0;
    }
    if (argc >= 4 && strcmp(argv[1], "udp") == 0) {
        int fd = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in address;
        memset(&address, 0, sizeof(address));
        address.sin_family = AF_INET;
        address.sin_port = htons((unsigned short)atoi(argv[3]));
        inet_pton(AF_INET, argv[2], &address.sin_addr);
        if (sendto(fd, "x", 1, 0, (struct sockaddr *)&address, sizeof(address)) < 0) {
            fprintf(stderr, "sendto: %s\n", strerror(errno));
            return PROBE_REFUSED;
        }
        printf("UDP-OK\n");
        return 0;
    }
    if (argc >= 4 && strcmp(argv[1], "tfo") == 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in address;
        memset(&address, 0, sizeof(address));
        address.sin_family = AF_INET;
        address.sin_port = htons((unsigned short)atoi(argv[3]));
        inet_pton(AF_INET, argv[2], &address.sin_addr);
        if (sendto(fd, "x", 1, MSG_FASTOPEN, (struct sockaddr *)&address, sizeof(address)) < 0) {
            fprintf(stderr, "sendto: %s\n", strerror(errno));
            return PROBE_REFUSED;
        }
        printf("TFO-OK\n");
        return 0;
    }
    if (argc >= 4 && strcmp(argv[1], "csend") == 0) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in address;
        memset(&address, 0, sizeof(address));
        address.sin_family = AF_INET;
        address.sin_port = htons((unsigned short)atoi(argv[3]));
        inet_pton(AF_INET, argv[2], &address.sin_addr);
        if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
            fprintf(stderr, "connect: %s\n", strerror(errno));
            return PROBE_REFUSED;
        }
        if (send(fd, "ping", MESSAGE_LENGTH, 0) != MESSAGE_LENGTH) {
            fprintf(stderr, "send: %s\n", strerror(errno));
            return PROBE_SEND_FAILED;
        }
        char reply[MESSAGE_LENGTH + 1] = { 0 };
        if (read(fd, reply, MESSAGE_LENGTH) != MESSAGE_LENGTH || memcmp(reply, "pong", MESSAGE_LENGTH) != 0) {
            return PROBE_REPLY_WRONG;
        }
        printf("CSEND-OK\n");
        return 0;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)atoi(argv[3]));
    inet_pton(AF_INET, argv[2], &address.sin_addr);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) {
        fprintf(stderr, "connect: %s\n", strerror(errno));
        return PROBE_REFUSED;
    }
    if (write(fd, "ping", MESSAGE_LENGTH) != MESSAGE_LENGTH) {
        return PROBE_SEND_FAILED;
    }
    char reply[MESSAGE_LENGTH + 1] = { 0 };
    if (read(fd, reply, MESSAGE_LENGTH) != MESSAGE_LENGTH || memcmp(reply, "pong", MESSAGE_LENGTH) != 0) {
        return PROBE_REPLY_WRONG;
    }
    printf("PROBE-OK\n");
    close(fd);
    return 0;
}
C
cat > "$WORK/listener.c" <<'C'
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
/* The status the listener ends with when it cannot bind its port. */
enum { LISTENER_BIND_FAILED = 3 };
/* How many connections may wait to be accepted. */
enum { LISTEN_BACKLOG = 4 };
/* The length of the "ping" it expects and the "pong" it answers with. */
enum { MESSAGE_LENGTH = sizeof("ping") - 1 };
int main(int argc, char **argv) {
    int server = socket(AF_INET, SOCK_STREAM, 0);
    int one = 1;
    setsockopt(server, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((unsigned short)atoi(argv[1]));
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(server, (struct sockaddr *)&address, sizeof(address)) != 0) {
        perror("bind");
        return LISTENER_BIND_FAILED;
    }
    listen(server, LISTEN_BACKLOG);
    printf("LISTENING\n");
    fflush(stdout);
    int client = accept(server, NULL, NULL);
    char buffer[MESSAGE_LENGTH + 1] = { 0 };
    if (read(client, buffer, MESSAGE_LENGTH) == MESSAGE_LENGTH && memcmp(buffer, "ping", MESSAGE_LENGTH) == 0) {
        ssize_t wrote = write(client, "pong", MESSAGE_LENGTH);
        (void)wrote;
    }
    close(client);
    close(server);
    return 0;
}
C

compiler=gcc-14
command -v "$compiler" >/dev/null 2>&1 || compiler=gcc
"$compiler" -O2 -o "$WORK/probe" "$WORK/probe.c" 2>"$WORK/cc.log" \
    || { bad "compile the probe" "$(cat "$WORK/cc.log")"; finish; }
"$compiler" -O2 -o "$WORK/listener" "$WORK/listener.c" 2>"$WORK/cc.log" \
    || { bad "compile the listener" "$(cat "$WORK/cc.log")"; finish; }

# The status the probe ends with when its call was refused; the probe's source names it too.
PROBE_REFUSED=10
# How often, and how far apart, the suite looks for the listener to be ready.
LISTENER_WAIT_ATTEMPTS=100
LISTENER_WAIT_SECONDS=0.05
PORT=18091
OTHER=18092
start_listener() {
  "$WORK/listener" "$1" > "$WORK/listener.out" 2>&1 &
  echo $!
  for _ in $(seq 1 "$LISTENER_WAIT_ATTEMPTS"); do grep -q LISTENING "$WORK/listener.out" 2>/dev/null && break; sleep "$LISTENER_WAIT_SECONDS"; done
}

# Two allow-lists, because the guard judges the two transports apart: a row with no third word
# is tcp, and a datagram is admitted only by a row that says udp. The stream assertions read the
# first file and the datagram ones the second, so each names the destination it is about.
printf '127.0.0.1 %s\n' "$PORT" > "$WORK/rules"
printf '127.0.0.1 %s udp\n' "$PORT" > "$WORK/rules-udp"
: > "$WORK/empty"

lp=$(start_listener "$PORT")
out="$("$GUARD" --rules "$WORK/rules" -- "$WORK/probe" inet 127.0.0.1 "$PORT" 2>&1)"
rc=$?
kill "$lp" 2>/dev/null
wait "$lp" 2>/dev/null
if [[ $rc -eq 0 && "$out" == *PROBE-OK* ]]; then
  ok "the shipped guard installs its filter under the image's default seccomp and permits an allow-listed connect"
else
  bad "the shipped guard installs its filter under the image's default seccomp and permits an allow-listed connect" "rc=$rc out=$out"
fi

out="$("$GUARD" --rules "$WORK/rules" -- "$WORK/probe" inet 127.0.0.1 "$OTHER" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "a connect to a port the allow-list does not name is refused"
else
  bad "a connect to a port the allow-list does not name is refused" "rc=$rc out=$out"
fi

out="$("$GUARD" --rules "$WORK/rules" -- "$WORK/probe" unix "$WORK/nosuch.sock" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "a UNIX-domain connect is refused, not made outside the sandbox"
else
  bad "a UNIX-domain connect is refused, not made outside the sandbox" "rc=$rc out=$out"
fi

lp=$(start_listener "$PORT")
out="$("$GUARD" --rules "$WORK/rules" -- "$WORK/probe" csend 127.0.0.1 "$PORT" 2>&1)"
rc=$?
kill "$lp" 2>/dev/null
wait "$lp" 2>/dev/null
if [[ $rc -eq 0 && "$out" == *CSEND-OK* ]]; then
  ok "an ordinary send on a connected socket still works"
else
  bad "an ordinary send on a connected socket still works" "rc=$rc out=$out"
fi

out="$("$GUARD" --rules "$WORK/rules-udp" --allow-ephemeral-udp-bind -- "$WORK/probe" udp 127.0.0.1 "$PORT" 2>&1)"
rc=$?
if [[ $rc -eq 0 && "$out" == *UDP-OK* ]]; then
  ok "a datagram to a destination the udp list names is allowed"
else
  bad "a datagram to a destination the udp list names is allowed" "rc=$rc out=$out"
fi

out="$("$GUARD" --rules "$WORK/rules-udp" --allow-ephemeral-udp-bind -- "$WORK/probe" udp 127.0.0.1 "$OTHER" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "a datagram to a destination the udp list does not name is refused"
else
  bad "a datagram to a destination the udp list does not name is refused" "rc=$rc out=$out"
fi

out="$("$GUARD" --rules "$WORK/rules" -- "$WORK/probe" tfo 127.0.0.1 "$PORT" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "a TCP Fast Open send is refused, so it cannot reach past connect"
else
  bad "a TCP Fast Open send is refused, so it cannot reach past connect" "rc=$rc out=$out"
fi

# Prove the guard's own refusal, not the environment's: run the probe without the guard first,
# and only when the call is ambiently allowed require the guarded run to refuse it with EACCES.
guard_refuses_ambiently_allowed() {
  local label="$1"
  shift
  local base_out
  local base_rc
  local g_out
  local g_rc
  base_out="$("$WORK/probe" "$@" 2>&1)"
  base_rc=$?
  if [[ $base_rc -ne 0 ]]; then
    skip "$label" "the environment itself refuses it (rc=$base_rc: $base_out), so the guard cannot be credited"
    return
  fi
  g_out="$("$GUARD" --rules "$WORK/rules" -- "$WORK/probe" "$@" 2>&1)"
  g_rc=$?
  if [[ $g_rc -eq "$PROBE_REFUSED" && "$g_out" == *"Permission denied"* ]]; then
    ok "$label"
  else
    bad "$label" "base_rc=$base_rc g_rc=$g_rc out=$g_out"
  fi
}

guard_refuses_ambiently_allowed "a raw socket is refused" raw
guard_refuses_ambiently_allowed "an ICMP datagram socket is refused" ping
guard_refuses_ambiently_allowed "setsid is refused, so a submission cannot leave the timeout's process group" setsid

out="$("$GUARD" --rules "$WORK/empty" -- "$WORK/probe" inet 127.0.0.1 "$PORT" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "an empty allow-list denies every connect, the deny-first baseline"
else
  bad "an empty allow-list denies every connect, the deny-first baseline" "rc=$rc out=$out"
fi

# No listener runs on $PORT here, so a datagram socket's connect (which only sets a default
# peer) succeeds while the old TCP-injection would fail with a refused connection.
out="$("$GUARD" --rules "$WORK/rules-udp" --allow-ephemeral-udp-bind -- "$WORK/probe" cudp 127.0.0.1 "$PORT" 2>&1)"
rc=$?
if [[ $rc -eq 0 && "$out" == *CUDP-OK* ]]; then
  ok "a connected datagram socket stays a datagram, not turned into TCP"
else
  bad "a connected datagram socket stays a datagram, not turned into TCP" "rc=$rc out=$out"
fi

out="$("$GUARD" --rules "$WORK/rules-udp" --allow-ephemeral-udp-bind -- "$WORK/probe" cudp 127.0.0.1 "$OTHER" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "a connected datagram socket to an unlisted destination is refused at connect"
else
  bad "a connected datagram socket to an unlisted destination is refused at connect" "rc=$rc out=$out"
fi

# The two directions of what #121 bought. Every other datagram assertion here passes on a guard
# that ignored the transport altogether, because each names a destination the list carries;
# these two are the only ones that fail on such a guard.
out="$("$GUARD" --rules "$WORK/rules" --allow-ephemeral-udp-bind -- "$WORK/probe" udp 127.0.0.1 "$PORT" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "a tcp rule does not admit a datagram to the same host and port"
else
  bad "a tcp rule does not admit a datagram to the same host and port" "rc=$rc out=$out"
fi

# A listener does run here, so an unguarded connect to this port would succeed. The refusal is
# therefore the guard's and not a connection nobody answered.
lp=$(start_listener "$PORT")
out="$("$GUARD" --rules "$WORK/rules-udp" --allow-ephemeral-udp-bind -- "$WORK/probe" inet 127.0.0.1 "$PORT" 2>&1)"
rc=$?
kill "$lp" 2>/dev/null
wait "$lp" 2>/dev/null
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "a udp rule does not admit a stream connect to the same host and port"
else
  bad "a udp rule does not admit a stream connect to the same host and port" "rc=$rc out=$out"
fi

printf '127.0.0.0/8 %s\n' "$PORT" > "$WORK/rules"
lp=$(start_listener "$PORT")
out="$("$GUARD" --rules "$WORK/rules" -- "$WORK/probe" inet 127.0.0.1 "$PORT" 2>&1)"
rc=$?
kill "$lp" 2>/dev/null
wait "$lp" 2>/dev/null
if [[ $rc -eq 0 && "$out" == *PROBE-OK* ]]; then
  ok "an IP range in [connect] reaches an address inside it"
else
  bad "an IP range in [connect] reaches an address inside it" "rc=$rc out=$out"
fi

out="$("$GUARD" --rules "$WORK/rules" -- "$WORK/probe" inet 8.8.8.8 "$PORT" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "an IP range refuses an address outside it that shares the allowed port"
else
  bad "an IP range refuses an address outside it that shares the allowed port" "rc=$rc out=$out"
fi

# The two checks above name the guard's flag themselves. These two go through the network layer,
# which is what has to pass it: a udp [connect] rule lets the kernel choose a source port, and a
# policy without one does not. A wildcard port keeps them independent of the Landlock version, as
# only a rule that names a port needs the version 10 UDP rights.
printf '[connect]\nallow 127.0.0.1 udp\n' > "$WORK/layer-udp.cfg"
printf '[connect]\nallow 127.0.0.1 tcp\n' > "$WORK/layer-tcp.cfg"
out="$(phobos-networksystem.sh --config "$WORK/layer-udp.cfg" -- "$WORK/probe" udp 127.0.0.1 "$PORT" 2>&1)"
rc=$?
if [[ $rc -eq 0 && "$out" == *UDP-OK* ]]; then
  ok "through the network layer, a udp [connect] rule lets a datagram go out from a socket that was never bound"
else
  bad "through the network layer, a udp [connect] rule lets a datagram go out from a socket that was never bound" "rc=$rc out=$out"
fi
out="$(phobos-networksystem.sh --config "$WORK/layer-tcp.cfg" -- "$WORK/probe" udp 127.0.0.1 "$PORT" 2>&1)"
rc=$?
if [[ $rc -eq "$PROBE_REFUSED" && "$out" == *"Permission denied"* ]]; then
  ok "through the network layer, a policy with no udp rule refuses the same datagram"
else
  bad "through the network layer, a policy with no udp rule refuses the same datagram" "rc=$rc out=$out"
fi

# The HTTP client of the Java Development Kit reads from non-blocking sockets on one thread, so a connected
# socket that had become blocking would hold that thread until the server gave up. The client's own time limit
# is kept by that same thread, so the run is limited from outside. A forbidden port is asked as well, and must
# be refused.
if command -v java >/dev/null 2>&1 && command -v jwebserver >/dev/null 2>&1; then
  cat > "$WORK/Client.java" <<'JAVA'
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

/** Requests one address twice and says whether both were answered. */
public class Client {

    /**
     * Sends the two requests.
     *
     * @param arguments the address
     */
    public static void main(String[] arguments) {
        HttpClient client = HttpClient.newHttpClient();
        HttpRequest request = HttpRequest.newBuilder(URI.create(arguments[0])).build();
        try {
            for (int count = 0; count < 2; count++) {
                System.out.println("STATUS " + client.send(request, HttpResponse.BodyHandlers.ofString()).statusCode());
            }
        } catch (Exception failure) {
            System.out.println("FAILED " + failure);
        }
        System.exit(0);
    }
}
JAVA
  # How long a run of the client may take, far above what loopback needs and below the server's own limit.
  CLIENT_LIMIT_SECONDS=20
  mkdir "$WORK/www"
  echo hello > "$WORK/www/index.html"
  jwebserver -b 127.0.0.1 -p "$PORT" -d "$WORK/www" > "$WORK/jwebserver.out" 2>&1 &
  web_pid=$!
  for _ in $(seq 1 "$LISTENER_WAIT_ATTEMPTS"); do grep -q "http://" "$WORK/jwebserver.out" && break; sleep "$LISTENER_WAIT_SECONDS"; done
  printf '127.0.0.1 %s\n' "$PORT" > "$WORK/rules"
  out="$(timeout "$CLIENT_LIMIT_SECONDS" "$GUARD" --rules "$WORK/rules" -- java "$WORK/Client.java" "http://127.0.0.1:${PORT}/index.html" 2>&1)"
  rc=$?
  if [[ $rc -eq 0 && "$(grep -c '^STATUS 200$' <<< "$out")" -eq 2 ]]; then
    ok "the Java HTTP client gets both answers from a permitted address"
  else
    bad "the Java HTTP client gets both answers from a permitted address" "rc=$rc out=$out web=$(cat "$WORK/jwebserver.out")"
  fi
  out="$(timeout "$CLIENT_LIMIT_SECONDS" "$GUARD" --rules "$WORK/rules" -- java "$WORK/Client.java" "http://127.0.0.1:${OTHER}/index.html" 2>&1)"
  rc=$?
  if [[ $rc -eq 0 && "$out" == *"FAILED java.net.ConnectException"*"Permission denied"* && "$out" != *STATUS* ]]; then
    ok "and is refused a port the list does not name"
  else
    bad "and is refused a port the list does not name" "rc=$rc out=$out"
  fi
  kill "$web_pid" 2>/dev/null
  wait "$web_pid" 2>/dev/null
else
  skip "the Java HTTP client works through the guard" "this image ships no Java Development Kit"
fi

finish
