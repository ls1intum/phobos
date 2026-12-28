/*
 * The type of every socket the sandboxed lineage opened, remembered by inode, so a connect
 * can tell a stream socket from a datagram socket.
 */
#ifndef PHOBOS_CONNECT_GUARD_SOCKET_TYPES_H
#define PHOBOS_CONNECT_GUARD_SOCKET_TYPES_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* The socket type the guard tracks, so that a connect can tell a stream socket (connected here
 * and injected, a boundary a raw syscall cannot step around) from a datagram socket (whose
 * connect only sets a default peer and is let through after the peer is checked). The guard
 * governs a whole forking lineage through one listener, so a child descriptor number is not
 * unique across it: two processes each hold their own descriptor N. A socket inode is unique
 * among the live sockets of the system, so the type is keyed by inode instead. The table is
 * open-addressed; an entry is overwritten when an inode is reused, because every socket()
 * re-records it, and one evicted under pressure reads back as unknown, which the connect path
 * refuses rather than let through. */
static constexpr size_t SOCKET_TYPE_TABLE_SIZE = 65536;
static constexpr uint8_t FD_TYPE_UNKNOWN = 0;
static constexpr uint8_t FD_TYPE_STREAM = 1;
static constexpr uint8_t FD_TYPE_DGRAM = 2;

/* Records the type of a socket by its inode, overwriting any earlier entry for that inode. A
 * full table evicts the entry at the hash slot, which then reads back as unknown. Inode zero is
 * not a socket and is ignored. */
void record_socket_type(uint64_t inode, uint8_t type);

/* Answers the tracked type of a socket by its inode, or UNKNOWN for one the guard never
 * recorded or one evicted from a full table. */
uint8_t lookup_socket_type(uint64_t inode);

/* The socket inode behind a descriptor of the process named, read from /proc. It serves two
 * callers: the supervisor's own fresh socket at socket() time, to record its type, and a child
 * descriptor parked on a trapped connect, to recall it. Answers 0 when the descriptor is not a
 * socket or /proc cannot answer; only a live socket yields an inode, so a descriptor since
 * reused for something that is not a socket reads back 0 and is treated as of unknown
 * provenance, which the connect path refuses rather than inject a socket over. */
uint64_t fd_socket_inode(pid_t owner_pid, int descriptor);

/* The open flags of a descriptor of the process named, read from /proc: the modes of the file behind it,
 * O_NONBLOCK among them, and O_CLOEXEC when the descriptor is closed on exec. Answers 0, no flag at all,
 * when /proc cannot answer. The process can change them at any time, so no decision may rest on them. */
int fd_open_flags(pid_t owner_pid, int descriptor);

/* The family and local port of the socket behind a descriptor of this process, as the kernel
 * reports them: port 0 for an INET or INET6 socket that was never bound, and for any other
 * family, whose address has no port. Answers false, and stores nothing, when the kernel cannot
 * report the address. */
bool socket_local_port(int descriptor, int *family, uint16_t *port);

/* Pins an INET or INET6 socket of this process to the loopback device right before the supervisor
 * lets it listen, so that only a client on this host can reach it, whatever address it bound and
 * without an outer container that has no network. A socket of any other family is left as it is.
 *
 * A socket that has no port yet is first bound here, to the address it holds and a port the kernel
 * picks, which grants what the kernel's own bind at listen() would (the caller has checked that
 * the policy grants a port the kernel picks), so that the IPv6 bind of a scoped address, which sets
 * a socket's device without any privilege and keeps it when the bind fails, can no longer reach
 * it: the kernel refuses every bind of a socket with a port before it reads the scope. The option
 * that binds an address without a port is cleared first, and a socket still without a port after
 * the bind is refused. Then SO_BINDTODEVICE names "lo" and is read back.
 *
 * Answers whether the socket is pinned or needs no pin. A false answer leaves the socket unfit to
 * listen: an address that needs a scope, a bind the kernel refuses, a device the kernel will not
 * change (a socket the command moved to another device, where this supervisor is unprivileged), or
 * one it reads back as something else. Assumes the command cannot set the socket's device itself,
 * which the guard's filter refuses. */
bool pin_listener_to_loopback(int descriptor);

#ifdef PHOBOS_CONNECT_GUARD_UNIT_TEST
/* Forgets every recorded socket, so each test case starts from an empty table. */
void socket_types_reset_for_tests(void);
#endif

#endif
