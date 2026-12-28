/*
 * phobos-seccomp-networksystem -- supervise the egress a sandboxed command makes, so it can be
 * allowed or refused by host address, which Landlock, enforcing by port alone, cannot do.
 *
 * The name is narrower than the program. connect() is what it decides against the
 * allow-list and connects on behalf of, and around that it closes the ways a command
 * could reach the network without one: socket(), so a raw, packet or ICMP socket is
 * refused before it exists; connect(), sendto(), sendmmsg() and sendmsg() on a datagram socket,
 * which the supervisor makes itself from copies of what the command named, so a destination
 * cannot change after it was judged and TCP Fast Open cannot open a connection past one; io_uring, a second syscall interface that would reach connect unseen; listen(), which
 * the supervisor runs itself, so a socket that was never bound cannot become a listener on a
 * port no bind rule judged, and which it pins to the loopback device first, so a listener is
 * reachable from this host only; the receive side of a datagram socket, which carries a locked
 * filter that takes datagrams from the host and the peers a UDP rule names only; the socket
 * options that would move a socket off that device or open its error queue to a sender outside;
 * and setsid/setpgid, which would take the command out of the group an outer timeout kills.
 * phobos-seccomp-networksystem-child.h holds the filter and says how sendmsg is trapped without
 * parking the child's own handoff of the notification descriptor.
 *
 * Usage:
 *   phobos-seccomp-networksystem [--verbose] [--rules FILE] [--broker ADDRESS:PORT]
 *                                [--allow-ephemeral-listen] [--allow-ephemeral-udp-bind]
 *                                [--landlock-bin PATH] [--report-filesystem] [--group-lock-above]
 *                                [--broker-log-fd N] [--name-responder ADDRESS:PORT]
 *                                [--nameserver ADDRESS]... -- COMMAND [ARGUMENTS...]
 *
 * It is one process that becomes two. It forks: the child is the sandboxed
 * lineage and the parent is the supervisor beside it.
 *
 *   parent  the supervisor. Never restricted. Reads each connect notification,
 *           decides against the allow-list, and for an allowed connection makes
 *           the connection itself and hands the connected socket back. Ignores
 *           SIGTERM and waits for the child, so an outer timeout's kill escalation
 *           reaches the command, then exits with the child's status, or with 16
 *           (PHB-ESTATUS) when that status could not be read.
 *   child   installs a seccomp filter that traps connect() to a user-notification
 *           file descriptor, sends that descriptor up to the supervisor, and execs
 *           the rest of the layer chain. The filter, and so the supervision,
 *           survives every exec down to the command.
 *
 * Why the supervisor connects on the command's behalf, for a stream socket, rather than
 * letting the kernel continue the trapped call (SECCOMP_USER_NOTIF_FLAG_CONTINUE): a continue
 * re-runs the original syscall against whatever is in the command's memory at that later
 * moment, so a command could show one address to the check and connect to another once it
 * passes. Making the connection here, from the address the check read, closes that window for
 * a stream connect. A datagram connect only sets a default peer, which cannot be injected, so the
 * supervisor makes it on its own descriptor for the same socket, and makes every datagram send
 * the same way, from copies of the address and the data it read out of the command once. The
 * command never runs a stream connect(), or a send that names a destination, itself.
 *
 * seccomp intercepts a connect at the syscall boundary, before the kernel path
 * where Landlock would check the port, and this supervisor then connects outside
 * Landlock. So where this guard runs it is the whole connect boundary, host and
 * port, and it enforces both from the allow-list rather than leaving the port to
 * Landlock. What it can enforce that a submission cannot step around is limited by
 * what it sees: it reads the destination address of the connect, so it holds a
 * rule that names an IP literal (and the loopback name) to that exact address, and
 * a rule that names a DNS hostname it cannot tie to an address here to the port
 * alone. A hostname rule's host is enforced by the egress broker, which the network
 * layer requires such a rule to run under and which checks the TLS host name the
 * guard cannot see; without the broker the network layer refuses the rule.
 *
 * It needs no privileges: with no_new_privs set, an ordinary process may install a
 * user-notification filter, and it reads the peer address and injects the socket
 * with process_vm_readv(2) and SECCOMP_IOCTL_NOTIF_ADDFD, both of which a parent
 * may do to its own child in an ordinary container. No CAP_SYS_ADMIN, no
 * capability, no container flag.
 *
 * This file is the sequence of stages and nothing else. What each stage works with lives
 * beside it:
 *
 *   phobos-seccomp-networksystem-options.h         the command line, read into one object
 *   phobos-seccomp-networksystem-rules.h           the allow-list and the decision on a destination
 *   phobos-seccomp-networksystem-child.h           the sandboxed half: install the filter, hand over
 *   phobos-seccomp-networksystem-supervisor.h      the supervising half: decide every trapped call
 *   phobos-seccomp-networksystem-handoff.h         the listener's handoff, signals, reaping, status
 *   phobos-seccomp-networksystem-destination.h     a destination read out of the command's memory
 *   phobos-seccomp-networksystem-datagram.h        the datagram connects and sends the supervisor makes
 *   phobos-seccomp-networksystem-receive-filter.h  the filter a datagram socket receives through
 *   phobos-seccomp-networksystem-held-sockets.h    the sockets the supervisor created and still holds
 *   phobos-seccomp-networksystem-socket-types.h    the type of every socket, remembered by inode
 *   phobos-seccomp-networksystem-seccomp-compat.h  the seccomp names older headers lack
 *   phobos-seccomp-networksystem-diagnostics.h     the setup exit status and the --verbose lines
 *   phobos-seccomp-networksystem-report.h          the lines it prints for the refusals it makes
 *   phobos-seccomp-networksystem-name-responder.h  the lookups of subdomains, answered on loopback
 *   phobos-seccomp-networksystem-broker-log.h      the egress broker's refusals, read from a pipe
 *   ../phobos-seccomp-filesystem/                  the denial reporter it carries: the observation
 *                                                  traps, the refusal answers, the lines and counts
 *
 * It is the run's one supervisor when the network layer is on, because a seccomp filter tree can
 * have one listener, so it also carries the denial reporter's traps (A.5 of the denial-reporting
 * plan): bind, to report a refused port, and with --report-filesystem the path calls, to report what
 * Landlock refuses. Those are answered with CONTINUE and decide nothing. The calls its own filter
 * refuses outright are answered with EACCES and reported. When the kernel cannot have the
 * observation traps (no Landlock, or no way to continue a supervised call) the filter is exactly
 * the one the guard had before it reported anything, and a notice says what goes unreported.
 *
 * It fails closed. If the filter cannot be installed, or the supervisor cannot be
 * handed the notification descriptor, the run is refused rather than left to run
 * with connect() unsupervised. A connect of a family it does not carry (a
 * UNIX-domain socket, say) is refused rather than made outside the Landlock view
 * the command is held to.
 */

#define _GNU_SOURCE
#include "phobos-seccomp-networksystem-broker-log.h"
#include "phobos-seccomp-networksystem-child.h"
#include "phobos-seccomp-networksystem-datagram.h"
#include "phobos-seccomp-networksystem-diagnostics.h"
#include "phobos-seccomp-networksystem-handoff.h"
#include "phobos-seccomp-networksystem-name-responder.h"
#include "phobos-seccomp-networksystem-options.h"
#include "phobos-seccomp-networksystem-receive-filter.h"
#include "phobos-seccomp-networksystem-resolve.h"
#include "phobos-seccomp-networksystem-rules.h"
#include "phobos-seccomp-networksystem-supervisor.h"

#include "../phobos-landlock-filesystem-and-networksystem/phobos-landlock-filesystem-and-networksystem-policy.h"
#include "../phobos-seccomp-filesystem/phobos-seccomp-filesystem-groups.h"
#include "../phobos-seccomp-filesystem/phobos-seccomp-filesystem-handoff.h"
#include "../phobos-seccomp-filesystem/phobos-seccomp-filesystem-message.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include <sys/socket.h>
#include <sys/wait.h>

/* ------------------------------------------------------------------ the call */

/* Says once what goes unreported in this run, and why. With --report-filesystem the filesystem
 * denials are lost with the bind ports; without it only the bind ports are. */
static void say_reporting_off(bool report_filesystem, const char *reason) {
    fprintf(stderr, "Phobos: %s not reported in this run, because %s.\n",
            report_filesystem ? "filesystem denials and bind ports are" : "bind ports are", reason);
}

/* Decides which observation traps the filter carries, and tells the reporter what it needs. A guard
 * that was not told the enforcer's path (no --landlock-bin) has nothing to arm on and adds none.
 * Otherwise the traps are added only when the kernel has Landlock, since without it there is no Landlock refusal
 * to report, and when a supervised call is proved to continue, because a refused CONTINUE would
 * leave a trapped call failed, which is a change of outcome a reporter must never make. When either
 * fails the guard keeps the filter it had before it reported anything. */
static enum guard_report_mode decide_report_mode(const struct guard_options *options,
                                                 int landlock_version) {
    if (options->landlock_bin == nullptr) {
        return GUARD_REPORT_NONE;
    }
    if (landlock_version < 1) {
        say_reporting_off(options->report_filesystem, "this kernel has no Landlock");
        return GUARD_REPORT_NONE;
    }
    if (!continue_supported()) {
        say_reporting_off(options->report_filesystem, "this kernel cannot continue a supervised call");
        return GUARD_REPORT_NONE;
    }
    return options->report_filesystem ? GUARD_REPORT_FILESYSTEM : GUARD_REPORT_NETWORK;
}

/* Refuses a --broker-log-fd that is not a pipe, since the layer asked for the broker's refusals and
 * would otherwise run without them. Answers whether the run can go on. */
static bool adopt_broker_log_from(const struct guard_options *options) {
    if (options->broker_log_descriptor == NO_BROKER_LOG) {
        return true;
    }
    if (!adopt_broker_log(options->broker_log_descriptor)) {
        report_failure("--broker-log-fd %d is not an open pipe this guard can read; refusing to run "
                       "rather than lose the broker's refusals",
                       options->broker_log_descriptor);
        return false;
    }
    configure_broker_log(options->broker_log_descriptor);
    return true;
}

/* Hands the name responder and the nameservers it stands in for to the module that redirects lookups.
 * Answers whether the endpoint was usable. */
static bool configure_lookups(const struct guard_options *options) {
    if (options->name_responder == nullptr) {
        return true;
    }
    if (!configure_name_responder(options->name_responder)) {
        report_failure("the name responder '%s' is not an IPv4 ADDRESS:PORT this guard can use",
                       options->name_responder);
        return false;
    }
    for (size_t index = 0; index < options->nameserver_count; index++) {
        add_redirected_nameserver(options->nameservers[index]);
    }
    return true;
}

/* Loads the rules, forks the sandboxed child and supervises it until it is gone, then ends
 * with its status. The supervisor passes SIGTERM, SIGHUP, SIGINT and SIGQUIT on to the command
 * and does not stop of them, so that a caller that cancels the run reaches the command and so
 * that, as an outer timeout's direct child, it stays alive until the command it waits on is gone.
 * The kill escalation then reaches the command, which was forked before and so keeps the default
 * disposition; the signals are taken only after the fork for that reason. */
int main(int argument_count, char *arguments[]) {
    struct guard_options options;
    parse_arguments(argument_count, arguments, &options);
    set_verbose(options.verbose);
    if (options.resolve) {
        return run_resolve_mode(options.resolver_endpoint, options.command, stdout);
    }
    if (options.answer_names) {
        return run_answer_mode(options.command, stdout);
    }
    configure_ephemeral_listen(options.allow_ephemeral_listen);
    configure_ephemeral_udp_bind(options.allow_ephemeral_udp_bind);
    if (!load_rules(options.rules_path)) {
        report_failure("cannot read the rules file '%s': %s; refusing to run rather than "
                       "fall open to allow-all",
                       options.rules_path, strerror(errno));
        return EXIT_CODE_SETUP_ERROR;
    }
    if (options.broker_endpoint != nullptr && !configure_broker(options.broker_endpoint)) {
        report_failure("the broker endpoint '%s' is not an ADDRESS:PORT this guard can use",
                       options.broker_endpoint);
        return EXIT_CODE_SETUP_ERROR;
    }
    if (!configure_lookups(&options)) {
        return EXIT_CODE_SETUP_ERROR;
    }
    if (!adopt_broker_log_from(&options)) {
        return EXIT_CODE_SETUP_ERROR;
    }
    if (!configure_receive_filter()) {
        return EXIT_CODE_SETUP_ERROR;
    }

    struct sigaction inherited_child_signal;
    take_default_child_signal(&inherited_child_signal);
    int landlock_version = options.landlock_bin != nullptr ? query_landlock_version() : 0;
    enum guard_report_mode mode = decide_report_mode(&options, landlock_version);
    configure_reporting(options.landlock_bin, landlock_version);
    groups_configure(mode != GUARD_REPORT_NONE, nullptr);
    configure_group_lock_attribution(options.group_lock_above && group_lock_present());

    int pair[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair) != 0) {
        report_failure("socketpair: %s", strerror(errno));
        return EXIT_CODE_SETUP_ERROR;
    }

    sigset_t forwarded;
    sigset_t before_fork;
    block_forwarded_signals(&forwarded, &before_fork);
    pid_t child = fork();
    if (child < 0) {
        report_failure("fork: %s", strerror(errno));
        return EXIT_CODE_SETUP_ERROR;
    }
    if (child == 0) {
        restore_child_signal(&inherited_child_signal);
        sigprocmask(SIG_SETMASK, &before_fork, nullptr);
        close(pair[0]);
        run_child(pair[1], options.command, mode);
    }

    forward_signals_to(child);
    sigprocmask(SIG_SETMASK, &before_fork, nullptr);

    close(pair[1]);
    int notify_descriptor = receive_descriptor(pair[0]);
    close(pair[0]);
    if (notify_descriptor < 0) {
        int status = 0;
        bool reaped = reap_command(child, &forwarded, &status);
        report_failure("the sandboxed command could not be supervised; refusing to run it");
        int code = reaped ? exit_code_from_status(status) : EXIT_CODE_SETUP_ERROR;
        return code == 0 ? EXIT_CODE_SETUP_ERROR : code;
    }

    supervise(notify_descriptor);
    close(notify_descriptor);

    int status = 0;
    bool reaped = reap_command(child, &forwarded, &status);
    report_summary();
    if (!reaped) {
        report_failure("the command's exit status could not be read, so the run cannot say "
                       "whether it succeeded (PHB-ESTATUS)");
        return EXIT_CODE_STATUS_UNREAD;
    }
    return exit_code_from_status(status);
}
