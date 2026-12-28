/*
 * The name responder: what lets the command look up a subdomain of a host a [connect] rule names.
 *
 * A name rule covers the subdomains of its host too, and the egress broker holds a connection to one
 * by its TLS host name. The command still has to resolve the name first. The names a policy spells out
 * have a line in /etc/hosts, but a subdomain is not known before the run, and the guard refuses the
 * DNS query for it. So the network layer starts this program a second time, in answer mode, beside the
 * broker and outside the sandbox, and the guard points a lookup at it.
 *
 * It answers from the names it was started with and asks nobody. No query leaves the machine through
 * it, so it is no way out for data, and what it answers is only the placeholder the broker is reached
 * through: the broker resolves the real address itself.
 *
 * The other half is the guard's: a datagram connect() to port 53 of a nameserver the command would ask
 * goes to the responder instead, unless a udp rule grants that nameserver, which then is asked itself.
 * Only connect() is redirected. A program that sends its query without connecting first would see the
 * answer come from an address it did not ask, and is refused as before.
 */
#ifndef PHOBOS_CONNECT_GUARD_NAME_RESPONDER_H
#define PHOBOS_CONNECT_GUARD_NAME_RESPONDER_H

#include "phobos-seccomp-networksystem-destination.h"

#include <netinet/in.h>
#include <stddef.h>
#include <stdio.h>

/* The most nameservers kept. The C library reads three from /etc/resolv.conf. */
static constexpr size_t NAMESERVERS_MAXIMUM = 8;

/* The largest reply: the question of the longest name, and one address. */
static constexpr size_t NAME_REPLY_MAXIMUM = 512;

/* Runs the answer mode: listens on a loopback port the kernel picks, writes "127.0.0.1:PORT" to out
 * and answers every query for one of the names, or a subdomain of one, until it is ended. Answers the
 * setup status when it cannot listen, or no longer. */
int run_answer_mode(char *const *names, FILE *out);

/* Writes the reply to one query into reply, which holds NAME_REPLY_MAXIMUM bytes, and answers its
 * length, or 0 for a packet that gets none: one that is not a single whole question of the standard
 * kind. For a name it covers, an A query gets the placeholder and any other type an empty answer; any
 * other name does not exist. */
size_t answer_name_query(const unsigned char *query, size_t length, char *const *names, unsigned char *reply);

/* Sets the responder lookups are redirected to, as IPv4 "ADDRESS:PORT". Answers whether it parsed. */
bool configure_name_responder(const char *endpoint);

/* Whether this run has a name responder. */
bool name_responder_configured(void);

/* Adds a nameserver whose lookups are redirected. Answers false when the table is full. One that is
 * not an address, such as a link-local one with a zone, is left out, which leaves it refused. */
bool add_redirected_nameserver(const char *address);

/* Whether a datagram connect to this destination is a lookup the responder answers. */
bool is_redirected_lookup(const struct destination *where);

/* The responder's address, which an IPv6 socket can connect to as well. */
const struct sockaddr_in *name_responder_address(void);

#ifdef PHOBOS_CONNECT_GUARD_UNIT_TEST
/* Forgets the responder and the nameservers. */
void name_responder_reset_for_tests(void);
#endif

#endif
