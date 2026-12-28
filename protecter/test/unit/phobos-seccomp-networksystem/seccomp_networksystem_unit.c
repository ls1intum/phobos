/*
 * Unit tests for phobos-seccomp-networksystem.
 *
 * The integration suite protecter/test/integration/seccomp_networksystem.sh and the acceptance suite
 * protecter/test/integration/landlock-filesystem-and-networksystem-acceptance/seccomp-networksystem-test.sh exercise the guard against a real
 * kernel, which is what proves it works. They cannot reach the failure paths,
 * though: a filter that will not install, a memory read that fails, a connection
 * that times out, a descriptor handoff that breaks. Those decide whether the guard
 * fails closed, so they are the ones that must not go untested.
 *
 * The file holding main is included with main renamed, so this file can provide its own,
 * and the modules beside it are linked, built with PHOBOS_CONNECT_GUARD_UNIT_TEST so the
 * functions that reset their tables for each case exist. Every syscall the guard
 * makes is interposed through the linker's --wrap, so success and failure can be
 * injected without a special kernel, and fork is wrapped so the parent and the child
 * halves of the guard can each be driven in turn. Cases that end in exit() run in a
 * forked child of the test and are judged by the exit status.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include <signal.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>

#ifndef PHOBOS_CONNECT_GUARD_UNIT_TEST
#define PHOBOS_CONNECT_GUARD_UNIT_TEST
#endif
#ifndef PHOBOS_REPORTER_UNIT_TEST
#define PHOBOS_REPORTER_UNIT_TEST
#endif
#define main sut_main
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem.c"
#undef main
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem-child.h"
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem-destination.h"
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem-held-sockets.h"
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem-name-responder.h"
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem-receive-filter.h"
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem-socket-types.h"
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem-report.h"
#include "../../../src/phobos-seccomp-networksystem/phobos-seccomp-networksystem-broker-log.h"
#include "../../../src/phobos-seccomp-filesystem/phobos-seccomp-filesystem-access.h"
#include "../../../src/phobos-seccomp-filesystem/phobos-seccomp-filesystem-filter.h"
#include "../../../src/phobos-seccomp-filesystem/phobos-seccomp-filesystem-groups.h"
#include "../../../src/phobos-seccomp-filesystem/phobos-seccomp-filesystem-message.h"
#include "../../../src/phobos-seccomp-filesystem/phobos-seccomp-filesystem-refusals.h"

/* The reporter's header is not included here: it reaches the enforcer's options header, whose
 * parse_arguments is not the guard's. Its reset function is declared by hand instead. */
void reset_reporter_for_tests(void);

#include <linux/filter.h>
#include <linux/seccomp.h>

/* ------------------------------------------------------------ the behaviour */

/* The descriptors, identifiers and addresses the wrapped calls hand out and the cases hand in.
 * None of them is real; each only has to be the same wherever it is handed on or read back. */
static constexpr long FAKE_LISTENER_DESCRIPTOR = 4;             /* the listener the child's filter install returns */
static constexpr int FAKE_OUTWARD_SOCKET_DESCRIPTOR = 7;        /* the socket the guard creates to connect */
static constexpr int FAKE_NOTIFY_DESCRIPTOR = 9;                /* the listener a case hands the supervisor itself */
static constexpr int FAKE_HANDOFF_SOCKET_DESCRIPTOR = 5;        /* the socket the listener is received on */
static constexpr int FAKE_TARGET_DESCRIPTOR = 5;                /* the command's descriptor a connect is made for */
static constexpr int FAKE_SOCKETPAIR_FIRST_END = 20;            /* the first end socketpair returns */
static constexpr int FAKE_SOCKETPAIR_SECOND_END = 21;           /* the second end socketpair returns */
static constexpr unsigned long FAKE_NOFILE_LIMIT = 4096;        /* a soft descriptor limit larger than the floor */
static constexpr int FAKE_BOOTSTRAP_DESCRIPTOR = 1023;          /* where the bootstrap end is moved under that limit; matches BOOTSTRAP_DESCRIPTOR_FLOOR */
static constexpr unsigned long FAKE_SMALL_NOFILE = 512;         /* a soft descriptor limit below the floor */
static constexpr int FAKE_SMALL_BOOTSTRAP = 511;                /* where the bootstrap end is moved under that small limit: FAKE_SMALL_NOFILE - 1 */
static constexpr int FAKE_RECEIVED_DESCRIPTOR = 30;             /* the descriptor recvmsg carries */
static constexpr int FAKE_ADDFD_DESCRIPTOR = 40;                /* the descriptor ADDFD reports installed */
static constexpr uint64_t FAKE_NOTIFICATION_ID = 555;           /* the id of every notification NOTIF_RECV returns */
static constexpr uint32_t FAKE_COMMAND_PID = 12345;             /* the pid of every notification NOTIF_RECV returns */
static constexpr pid_t FAKE_CHILD_PID = 99;                     /* what the wrapped fork returns on the parent path */
static constexpr uint64_t FAKE_ADDRESS_POINTER = 0x4000;        /* a command pointer to an address or a message vector */
static constexpr uintptr_t FAKE_MESSAGE_NAME_POINTER = 0x5000;  /* msg_name inside a faked sendmmsg entry */
static constexpr uintptr_t FAKE_IOVEC_POINTER = 0x1000000;      /* msg_iov inside a faked message header, beyond any faked sendmmsg vector */
static constexpr uintptr_t FAKE_DATA_POINTER = 0x2000000;       /* the data a faked send names, up to FAKE_DATA_SPAN bytes */
static constexpr uintptr_t FAKE_DATA_SPAN = 0x1000000;          /* how far past FAKE_DATA_POINTER a read still counts as data */
static constexpr size_t FAKE_DATAGRAM_LENGTH = 16;              /* the length of every segment a faked send names */
static constexpr uint16_t FAKE_DNS_ID = 0xBEEF;                 /* what the wrapped getrandom hands out, so a case knows the id */
static constexpr size_t DNS_TEST_HEADER = 12;                   /* the length of a DNS message's header */
static constexpr size_t DNS_TEST_OPT_RECORD = 11;               /* the EDNS0 record the query ends with */

/* The port the wrapped getsockname reports once the guard has bound a socket itself, and the index
 * the wrapped if_nametoindex gives the loopback interface. */
static constexpr uint16_t FAKE_KERNEL_PORT = 50123;
static constexpr unsigned int FAKE_LOOPBACK_INDEX = 1;

/* The Landlock version the wrapped query reports unless a case says otherwise. */
static constexpr int FAKE_LANDLOCK_VERSION = 8;

/* The exit status the wrapped execvp ends the child with, in place of a successful exec. */
static constexpr int EXEC_STAND_IN_EXIT_STATUS = 200;

/* main's exit status when the shared record cannot be mapped, so no case can run. */
static constexpr int HARNESS_SETUP_FAILURE = 2;

/* A notif_addfd_result or notif_send_result that fails the call with ENOENT, as when the
 * command has gone; -1 fails it with an error of the guard's own. */
static constexpr int FAKE_FAILS_TARGET_GONE = -2;

/* In a heterogeneous sendmmsg batch, every address read from this one on reports the
 * other port, so a later entry names a destination the first does not. */
static constexpr int HETEROGENEOUS_FIRST_DIFFERING_READ = 2;
static constexpr uint16_t HETEROGENEOUS_LATER_PORT = 9999;

/* What the wrapped recvmsg gets wrong in the control message, if anything. */
enum recvmsg_fault {
    RECVMSG_WELL_FORMED,  /* SOL_SOCKET, SCM_RIGHTS and room for one descriptor */
    RECVMSG_WRONG_LEVEL,  /* IPPROTO_IP in place of SOL_SOCKET */
    RECVMSG_WRONG_TYPE,   /* SCM_CREDENTIALS in place of SCM_RIGHTS */
    RECVMSG_WRONG_LENGTH  /* a length with no room for a descriptor */
};

/* What the wrapped resolver answers a query of one record type with. */
enum dns_behaviour {
    DNS_NORMAL,             /* two IPv4 addresses for A, one IPv6 address for AAAA */
    DNS_NO_RECORDS,         /* no error, and no record */
    DNS_NXDOMAIN,           /* the name does not exist */
    DNS_SERVFAIL,           /* the resolver failed */
    DNS_TRUNCATED,          /* the truncation bit set */
    DNS_SILENT,             /* no answer at all */
    DNS_WRONG_ID,           /* an answer to another query */
    DNS_WRONG_QUESTION,     /* an answer whose question is another name */
    DNS_NOT_A_RESPONSE,     /* the query echoed back, not marked as a response */
    DNS_NONSTANDARD_OPCODE, /* a response with an opcode that is not a query */
    DNS_TWO_QUESTIONS,      /* a response that claims two questions */
    DNS_MANY,               /* twenty addresses of the asked type */
    DNS_ALIAS,              /* an alias record, then the addresses */
    DNS_FOREIGN_CLASS,      /* records of a class other than the Internet one */
    DNS_OTHER_TYPE,         /* an AAAA record in the answer to an A query, and the other way round */
    DNS_LABEL_OWNER,        /* the normal answer, its records named by labels, not a pointer */
    DNS_FOREIGN_OWNER,      /* well formed address records that belong to another name */
    DNS_ALIAS_CHAIN,        /* the address first, then two aliases that lead to it, in the wrong order */
    DNS_ALIAS_LOOP,         /* two aliases that lead to each other, and an address for neither */
    DNS_ALIAS_DEEP,         /* a chain of ten aliases, the address at the end of it */
    DNS_ALIAS_TARGET_CUT,   /* an alias whose target runs past the end of its data */
    DNS_TOO_MANY_RECORDS,   /* more records than one answer may hold */
    DNS_OWNER_WITH_DOT,     /* an address record owned by one label that holds a dot, spelling the name asked */
    DNS_OWNER_WITH_ZERO     /* an address record owned by labels one of which holds a zero byte */
};

/* What the wrapped readlink answers for a descriptor's /proc link. */
enum readlink_answer {
    READLINK_SOCKET,  /* socket:[inode], with the arranged readlink_inode */
    READLINK_PIPE,    /* a pipe, so no socket at all */
    READLINK_FAILS    /* EACCES, as when /proc cannot be read */
};

/* Room for the link text the wrapped readlink writes. */
static constexpr size_t READLINK_TEXT_LENGTH = 64;

/* Room for the filter the child installs, so a case can run it against a seccomp_data of its
 * own. Generous: a filter longer than this is a filter nobody meant to write. */
static constexpr size_t CAPTURED_FILTER_LENGTH = 192;

/* An audit architecture the build's own syscall numbers do not belong to, used to ask the
 * filter what it does with a call arriving under a foreign ABI. */
static constexpr uint32_t FOREIGN_AUDIT_ARCH = 0xdead0000;

/* What the wrapped calls should do, and what they were handed. The record lives in
 * shared memory because a case that ends in exit() runs in a forked child of the
 * test while the assertions are made by the parent. */
/* Room for the handler of every signal number the supervisor installs one for. */
static constexpr int SIGNAL_SLOTS = 64;

struct behaviour {
    /* seccomp NEW_LISTENER (via syscall) */
    long seccomp_listener_result;
    /* The filter the child handed SECCOMP_SET_MODE_FILTER, kept so a case can run it. */
    struct sock_filter installed_filter[CAPTURED_FILTER_LENGTH];
    unsigned short installed_filter_length;
    /* The second, listener-less filter that locks out the bootstrap sendmsg, kept apart. */
    struct sock_filter installed_filter2[CAPTURED_FILTER_LENGTH];
    unsigned short installed_filter2_length;
    long sendmsg_lockout_result;
    /* what the denial reporter's preflight answers, and what it was asked */
    int landlock_version;
    int continue_supported_answer;
    int group_lock_answer;
    int in_domain;              /* whether the reporter says the calling task is in the filesystem domain */
    int preflight_calls;
    /* SECCOMP_GET_NOTIF_SIZES (via syscall) */
    int notif_sizes_result;
    int notif_sizes_small;
    /* socketpair, fork, prctl, signal, execvp */
    int socketpair_result;
    long fork_result;
    int prctl_result;
    int execvp_returns;
    /* getrlimit and dup2, for moving the bootstrap descriptor high before the filters go on */
    int getrlimit_result;
    unsigned long rlimit_nofile_cur;
    int dup2_fails;
    /* sendmsg / recvmsg for the descriptor handoff */
    ssize_t sendmsg_result;
    int sendmsg_eintr_once;
    ssize_t recvmsg_result;
    int recvmsg_bad_cmsg;
    int recvmsg_wrong;
    int recvmsg_eintr_once;
    /* the notification descriptor traffic */
    int notif_recv_result;
    int notif_recv_nr;
    uint32_t notif_recv_arch;   /* when not zero, the architecture the notification claims */
    int notif_socket_domain;
    int notif_socket_type;
    int notif_socket_protocol;
    unsigned int notif_send_flags;
    int mmsg_mode;
    int mmsg_name_missing;
    int mmsg_addr_short;
    int mmsg_hetero;
    int msg_mode;
    int msg_name_missing;
    int addr_read_seen;
    unsigned int mmsg_count;
    int mmsg_vlen_zero;
    int id_valid_seen;
    int id_valid_fail_at;
    int notif_recv_family;
    uint16_t notif_recv_port;
    uint32_t notif_recv_v4_addr;
    uint32_t notif_recv_target_fd;
    int notif_id_valid_result;
    int notif_addfd_result;
    int notif_send_result;
    int readlink_kind;
    unsigned long long readlink_inode;
    const char *fdinfo_text;    /* what the command's fdinfo file holds; null when it cannot be opened */
    char fdinfo_path[48];       /* the fdinfo file last asked for */
    unsigned int addfd_newfd_flags;     /* the descriptor flags of the last ADDFD */
    int fcntl_fails;
    int fcntl_calls;
    int fcntl_fail_at;          /* the 1-based fcntl call that fails; 0 never */
    int read_eintr_once;
    short broker_revents;       /* what the next supervise poll reports for the broker pipe */
    char unix_path[32];         /* when not empty, the path a faked UNIX address names */
    /* the listen the supervisor runs itself, and the socket address it reads first */
    int notif_listen_backlog;
    int notif_option_level;     /* the level and name a setsockopt notification carries */
    int notif_option_name;
    int listen_result;
    int listen_errno;
    int listen_calls;
    int last_listen_backlog;
    int last_listen_descriptor;
    int getsockname_result;
    int getsockname_family;
    uint16_t getsockname_port;
    int getsockname_calls;
    int getsockname_fail_at;    /* the 1-based getsockname call that fails; 0 never */
    char getsockname_v6_address[48];  /* when not empty, the IPv6 address getsockname reports */
    uint32_t getsockname_scope_id;
    /* the pin of a listener to the loopback device, and the receive filter of a datagram socket */
    int setsockopt_calls;
    int setsockopt_fail_level;  /* with setsockopt_fail_name, the option that fails, with setsockopt_errno */
    int setsockopt_fail_name;
    int setsockopt_errno;
    int setsockopt_fail_at;     /* the 1-based setsockopt call that fails, with setsockopt_errno; 0 never */
    int last_setsockopt_level;
    int last_setsockopt_name;
    char last_device_set[16];
    unsigned short last_attached_length;
    int attach_calls;
    int lock_calls;
    int no_port_cleared;
    int bind_calls;
    int bind_result;
    int last_bind_family;
    uint32_t last_bind_scope_id;
    uint16_t bound_port;        /* the port getsockname reports once bind was called */
    char bound_device[16];      /* what getsockopt reads back as the socket's device */
    int device_read_fails;
    unsigned int loopback_index;
    int socket_fail_family;     /* a family socket() fails for, with socket_fail_errno */
    int socket_fail_errno;
    /* the datagrams the supervisor sends itself */
    int sendto_result;          /* 0: the whole length goes; above 0: that many bytes; below 0: fail */
    int sendto_errno;
    int sendto_calls;
    int sendto_eagain_first;    /* how many calls fail with EAGAIN before one is let go */
    int sendto_eintr_once;
    size_t last_sendto_length;
    int last_sendto_flags;
    socklen_t last_sendto_name_length;
    uint16_t last_sendto_port;
    int fcntl_getfl_value;
    int fcntl_setfd_value;      /* the argument of the last F_SETFD */
    int fcntl_setfl_value;      /* the argument of the last F_SETFL */
    int last_connect_descriptor;
    int writev_fail_at;         /* the 1-based write-back that fails, and every one after it; 0 never */
    int writev_short;           /* when not zero, a write-back that reports fewer bytes than asked */
    int writev_calls;
    unsigned int written_lengths[8];
    int iov_count;              /* the segments a faked message header names */
    size_t segment_length;      /* the length of each of them */
    size_t message_iovlen;      /* when not zero, msg_iovlen claims this instead */
    int message_control;        /* when not zero, the header carries ancillary data */
    int iov_unreadable;
    int data_unreadable;
    size_t sendto_length;       /* the length argument of a faked sendto */
    socklen_t sendto_address_length;  /* when not zero, the address length argument of a faked sendto */
    /* the resolve mode's lookups: what each record type is answered with, and what it was asked */
    int dns_active;             /* set while a resolve case runs, so poll and send know whose they are */
    int dns_behaviour[2];       /* for A (0) and AAAA (1), a dns_behaviour value */
    int dns_strays;             /* how many packets that are not the answer arrive before it, per try */
    int dns_stray_remaining;
    int dns_cut_to;             /* when not zero, the reply is cut to this many bytes */
    int dns_count_override;     /* when not negative, the reply's answer count is this */
    int dns_poke_offset;        /* when not negative, a byte of the first answer is changed */
    int dns_poke_value;
    int dns_poke_second;        /* the byte after it, which a pointer needs as its second half */
    int dns_record_class;       /* when not zero, the class of the records in the reply */
    int recv_fails;
    /* the name responder's socket: an interruption, then one query, then an error that ends the mode */
    int recvfrom_calls;
    unsigned char lookup[512];
    size_t lookup_length;
    unsigned char last_reply[512];
    int getrandom_fails;
    int getrandom_eintr_once;
    int getrandom_short_once;   /* when set, the next call fills one byte only */
    int getrandom_calls;
    int dns_queries;
    unsigned char dns_query[512];
    size_t dns_query_length;
    /* the peer-address read */
    ssize_t process_vm_readv_result;
    /* the outward connection */
    int socket_result;
    int connect_result;      /* 0 ok, -1 sets connect_errno */
    int connect_errno;
    int last_connect_family;
    uint16_t last_connect_port;
    int poll_result;
    int poll_eintr_once;
    int poll_calls;
    short poll_revents;
    int getsockopt_result;
    int getsockopt_so_error;
    /* the PROXY header the guard sends a broker before the command's bytes */
    int send_calls;
    int send_fails;
    int send_eintr_once;
    int send_short_once;
    unsigned char captured_header[128];
    size_t captured_header_length;
    /* the supervise loop */
    int supervise_services;
    int supervise_poll_error;
    int supervise_poll_eintr_once;
    /* the wait for the broker's lines once supervision is over */
    int settle_poll_calls;
    int settle_poll_eintr_once;
    int settle_poll_signal;     /* when set, the interrupted poll first delivers SIGTERM to the supervisor */
    int settle_poll_error;
    int settle_poll_hangup;     /* when set, every poll reports a hangup with nothing to read */
    int settle_poll_last_timeout;
    int settle_signal_blocked;  /* whether SIGTERM was blocked when the last wait began */
    int settle_mask_admits;     /* whether the mask the last wait was given lets SIGTERM in */
    int settle_line_fd;         /* when not zero, settle_line is written to it before the first poll */
    int settle_close_after_write;  /* when set, settle_line_fd is closed once the line is written */
    char settle_line[256];
    int realloc_fails;
    int clock_fail_at;          /* the 1-based clock_gettime call that fails; 0 never */
    int clock_calls;
    /* what was observed */
    int last_answer_error;
    int64_t last_answer_val;
    uint32_t last_answer_flags;
    int answers;
    int addfd_calls;
    int connect_calls;
    int recorded_child_status;
    int waitpid_eintr_once;
    int waitpid_echild;
    int notif_send_eintr;
    /* sigaction on SIGCHLD: how often the default was taken (with the old one kept) and how
     * often a kept disposition was given back */
    int child_signal_taken;
    int child_signal_restored;
    int calloc_fails;
    /* signal and kill: the handlers the supervisor installed, and what they then sent */
    void (*signal_handler[SIGNAL_SLOTS])(int);
    int kill_calls;
    int last_kill_pid;
    int last_kill_signal;
    unsigned int kill_signal_mask;
    int signals_at_reap;
};

static struct behaviour *bx;

static void reset_behaviour(void) {
    memset(bx, 0, sizeof(*bx));
    bx->notif_recv_nr = __NR_connect;
    bx->seccomp_listener_result = FAKE_LISTENER_DESCRIPTOR;
    bx->notif_sizes_result = 0;
    bx->socketpair_result = 0;
    bx->prctl_result = 0;
    bx->sendmsg_result = 1;
    bx->recvmsg_result = 1;
    bx->socket_result = FAKE_OUTWARD_SOCKET_DESCRIPTOR;
    bx->connect_result = 0;
    bx->getsockopt_result = 0;
    bx->getrlimit_result = 0;
    bx->rlimit_nofile_cur = FAKE_NOFILE_LIMIT;
    bx->dup2_fails = 0;
    connect_rules_reset_for_tests();
    broker_reset_for_tests();
    set_verbose(false);
    socket_types_reset_for_tests();
    held_sockets_reset_for_tests();
    ephemeral_listen_reset_for_tests();
    ephemeral_udp_bind_reset_for_tests();
    name_responder_reset_for_tests();
    bx->getsockname_family = AF_INET;
    bx->bound_port = FAKE_KERNEL_PORT;
    snprintf(bx->bound_device, sizeof(bx->bound_device), "lo");
    bx->loopback_index = FAKE_LOOPBACK_INDEX;
    receive_filter_set_for_tests(RECEIVE_FILTER_NEEDLESS);
    bx->iov_count = 1;
    bx->segment_length = FAKE_DATAGRAM_LENGTH;
    bx->sendto_length = FAKE_DATAGRAM_LENGTH;
    bx->dns_count_override = -1;
    bx->dns_poke_offset = -1;
    bx->landlock_version = FAKE_LANDLOCK_VERSION;
    bx->continue_supported_answer = 1;
    reporting_reset_for_tests();
    groups_reset_for_tests();
    broker_log_reset_for_tests();
    forwarded_signal_reset_for_tests();
    reset_report_for_tests();
    reset_reporter_for_tests();
}

/* ------------------------------------------------------------------- wraps */

/* The guard ends the child with _exit, which does not flush the coverage counters. So that
 * the paths run in a forked child of the test are still measured, this dumps them first. The
 * dump function is weak, so a plain (non-instrumented) build links without it. */
extern void __gcov_dump(void) __attribute__((weak));
void __real__exit(int status) __attribute__((noreturn));
void __wrap__exit(int status) __attribute__((noreturn));
void __wrap__exit(int status) {
    if (__gcov_dump != NULL) {
        __gcov_dump();
    }
    __real__exit(status);
}

void *__real_calloc(size_t count, size_t size);
void *__wrap_calloc(size_t count, size_t size) {
    if (bx != NULL && bx->calloc_fails) {
        errno = ENOMEM;
        return NULL;
    }
    return __real_calloc(count, size);
}

long __real_syscall(long number, ...);
long __wrap_syscall(long number, ...) {
    va_list arguments;
    va_start(arguments, number);
    unsigned long a1 = va_arg(arguments, unsigned long);
    unsigned long a2 = va_arg(arguments, unsigned long);
    unsigned long a3 = va_arg(arguments, unsigned long);
    va_end(arguments);
    if (number == SYS_seccomp && a1 == SECCOMP_SET_MODE_FILTER) {
        const struct sock_fprog *program = (const struct sock_fprog *)(uintptr_t)a3;
        if (a2 & SECCOMP_FILTER_FLAG_NEW_LISTENER) {
            if (program != NULL && program->len <= CAPTURED_FILTER_LENGTH) {
                memcpy(bx->installed_filter, program->filter,
                       (size_t)program->len * sizeof(struct sock_filter));
                bx->installed_filter_length = program->len;
            }
            if (bx->seccomp_listener_result < 0) {
                errno = EACCES;
            }
            return bx->seccomp_listener_result;
        }
        if (program != NULL && program->len <= CAPTURED_FILTER_LENGTH) {
            memcpy(bx->installed_filter2, program->filter,
                   (size_t)program->len * sizeof(struct sock_filter));
            bx->installed_filter2_length = program->len;
        }
        if (bx->sendmsg_lockout_result != 0) {
            errno = EACCES;
        }
        return bx->sendmsg_lockout_result;
    }
    if (number == SYS_seccomp && a1 == SECCOMP_GET_NOTIF_SIZES) {
        struct seccomp_notif_sizes *sizes = (struct seccomp_notif_sizes *)(uintptr_t)a3;
        if (bx->notif_sizes_result != 0) {
            errno = EINVAL;
            return -1;
        }
        if (bx->notif_sizes_small) {
            sizes->seccomp_notif = 1;
            sizes->seccomp_notif_resp = 1;
        } else {
            sizes->seccomp_notif = sizeof(struct seccomp_notif);
            sizes->seccomp_notif_resp = sizeof(struct seccomp_notif_resp);
        }
        sizes->seccomp_data = sizeof(struct seccomp_data);
        return 0;
    }
    return __real_syscall(number, a1, a2, a3);
}

int __wrap_socketpair(int domain, int type, int protocol, int pair[2]) {
    (void)domain;
    (void)type;
    (void)protocol;
    if (bx->socketpair_result != 0) {
        errno = EMFILE;
        return -1;
    }
    pair[0] = FAKE_SOCKETPAIR_FIRST_END;
    pair[1] = FAKE_SOCKETPAIR_SECOND_END;
    return 0;
}

/* The three checks the guard makes before it forks, answered by the case instead of the kernel. */
int __wrap_query_landlock_version(void) {
    bx->preflight_calls++;
    return bx->landlock_version;
}

bool __wrap_continue_supported(void) {
    bx->preflight_calls++;
    return bx->continue_supported_answer != 0;
}

bool __wrap_reporter_task_in_domain(int notify_descriptor, const struct seccomp_notif *request) {
    (void)notify_descriptor;
    (void)request;
    return bx->in_domain != 0;
}

bool __wrap_group_lock_present(void) {
    bx->preflight_calls++;
    return bx->group_lock_answer != 0;
}

int __wrap_getrlimit(int resource, struct rlimit *limit) {
    (void)resource;
    if (bx->getrlimit_result != 0) {
        errno = EINVAL;
        return -1;
    }
    limit->rlim_cur = (rlim_t)bx->rlimit_nofile_cur;
    limit->rlim_max = (rlim_t)bx->rlimit_nofile_cur;
    return 0;
}

int __wrap_dup2(int old_descriptor, int new_descriptor) {
    (void)old_descriptor;
    if (bx->dup2_fails) {
        errno = EBADF;
        return -1;
    }
    return new_descriptor;
}

pid_t __real_fork(void);
pid_t __wrap_fork(void) {
    return (pid_t)bx->fork_result;
}

int __wrap_prctl(int option, ...) {
    (void)option;
    if (bx->prctl_result != 0) {
        errno = EPERM;
        return -1;
    }
    return 0;
}

void (*__wrap_signal(int signum, void (*handler)(int)))(int) {
    if (signum > 0 && signum < SIGNAL_SLOTS) {
        bx->signal_handler[signum] = handler;
    }
    return NULL;
}

/* Records each change of SIGCHLD's disposition, then makes it: giving it the default while keeping
 * the old one is the supervisor taking it over, and setting one without keeping is giving it back. */
int __real_sigaction(int signum, const struct sigaction *action, struct sigaction *old);
int __wrap_sigaction(int signum, const struct sigaction *action, struct sigaction *old) {
    if (signum == SIGCHLD && action != NULL && old != NULL && action->sa_handler == SIG_DFL) {
        bx->child_signal_taken++;
    } else if (signum == SIGCHLD && action != NULL && old == NULL) {
        bx->child_signal_restored++;
    }
    return __real_sigaction(signum, action, old);
}

int __wrap_kill(pid_t pid, int signum) {
    bx->kill_calls++;
    bx->last_kill_pid = (int)pid;
    bx->last_kill_signal = signum;
    bx->kill_signal_mask |= 1u << signum;
    return 0;
}

int __wrap_execvp(const char *file, char *const argv[]) {
    (void)file;
    (void)argv;
    if (bx->execvp_returns) {
        errno = ENOENT;
        return -1;
    }
    _exit(EXEC_STAND_IN_EXIT_STATUS);
}

pid_t __wrap_waitpid(pid_t pid, int *status, int options) {
    (void)options;
    if (bx->signals_at_reap) {
        bx->signals_at_reap = 0;
        for (int number = 1; number < SIGNAL_SLOTS; number++) {
            if (bx->signal_handler[number] != nullptr) {
                bx->signal_handler[number](number);
            }
        }
    }
    if (bx->waitpid_eintr_once) {
        bx->waitpid_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    if (bx->waitpid_echild) {
        errno = ECHILD;
        return -1;
    }
    if (status != NULL) {
        *status = bx->recorded_child_status;
    }
    return pid;
}

ssize_t __wrap_sendmsg(int fd, const struct msghdr *message, int flags) {
    (void)fd;
    (void)message;
    (void)flags;
    if (bx->sendmsg_eintr_once) {
        bx->sendmsg_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    if (bx->sendmsg_result < 0) {
        errno = EPIPE;
    }
    return bx->sendmsg_result;
}

ssize_t __wrap_recvmsg(int fd, struct msghdr *message, int flags) {
    (void)fd;
    (void)flags;
    if (bx->recvmsg_eintr_once) {
        bx->recvmsg_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    if (bx->recvmsg_result != 1) {
        errno = ECONNRESET;
        return bx->recvmsg_result;
    }
    if (bx->recvmsg_bad_cmsg) {
        message->msg_controllen = 0;
        return 1;
    }
    struct cmsghdr *header = CMSG_FIRSTHDR(message);
    header->cmsg_level = bx->recvmsg_wrong == RECVMSG_WRONG_LEVEL ? IPPROTO_IP : SOL_SOCKET;
    header->cmsg_type = bx->recvmsg_wrong == RECVMSG_WRONG_TYPE ? SCM_CREDENTIALS : SCM_RIGHTS;
    header->cmsg_len = bx->recvmsg_wrong == RECVMSG_WRONG_LENGTH ? CMSG_LEN(0) : CMSG_LEN(sizeof(int));
    int descriptor = FAKE_RECEIVED_DESCRIPTOR;
    memcpy(CMSG_DATA(header), &descriptor, sizeof(int));
    return 1;
}

/* Stands in for reading the command's memory. A result of 0 arranged by a case is a
 * short read: fewer bytes than asked. Otherwise it fills the destination the guard is
 * reading into with a socket address of the requested family, so the read looks like
 * the command's real connect target. The real call reads the whole requested length
 * from the command's memory; this reports that, so read_peer_address sees the full
 * read it asked for. */
ssize_t __wrap_process_vm_readv(pid_t pid, const struct iovec *local, unsigned long liovcnt,
                                const struct iovec *remote, unsigned long riovcnt,
                                unsigned long flags) {
    (void)pid;
    (void)riovcnt;
    (void)flags;
    if (bx->process_vm_readv_result < 0) {
        errno = EFAULT;
        return -1;
    }
    if (bx->process_vm_readv_result == 0) {
        return 0;
    }
    uintptr_t remote_base = (uintptr_t)remote->iov_base;
    if (remote_base == FAKE_IOVEC_POINTER) {
        if (bx->iov_unreadable) {
            return 0;
        }
        struct iovec *segments = local->iov_base;
        for (size_t index = 0; index < local->iov_len / sizeof(struct iovec); index++) {
            segments[index].iov_base = (void *)(FAKE_DATA_POINTER + index * FAKE_DATAGRAM_LENGTH);
            segments[index].iov_len = bx->segment_length;
        }
        return (ssize_t)local->iov_len;
    }
    if (remote_base >= FAKE_DATA_POINTER && remote_base < FAKE_DATA_POINTER + FAKE_DATA_SPAN) {
        if (bx->data_unreadable) {
            return 0;
        }
        memset(local->iov_base, 0xAB, local->iov_len);
        return (ssize_t)local->iov_len;
    }
    if (bx->mmsg_mode && local->iov_len == sizeof(struct mmsghdr)) {
        struct mmsghdr batch_entry;
        memset(&batch_entry, 0, sizeof(batch_entry));
        if (!bx->mmsg_name_missing) {
            batch_entry.msg_hdr.msg_name = (void *)FAKE_MESSAGE_NAME_POINTER;
            batch_entry.msg_hdr.msg_namelen = sizeof(struct sockaddr_in);
        }
        batch_entry.msg_hdr.msg_iov = (struct iovec *)FAKE_IOVEC_POINTER;
        batch_entry.msg_hdr.msg_iovlen = bx->message_iovlen != 0 ? bx->message_iovlen : (size_t)bx->iov_count;
        batch_entry.msg_hdr.msg_controllen = bx->message_control ? 8 : 0;
        memcpy(local->iov_base, &batch_entry, local->iov_len);
        return (ssize_t)local->iov_len;
    }
    if (bx->msg_mode && local->iov_len == sizeof(struct msghdr)) {
        struct msghdr header;
        memset(&header, 0, sizeof(header));
        if (!bx->msg_name_missing) {
            header.msg_name = (void *)FAKE_MESSAGE_NAME_POINTER;
            header.msg_namelen = sizeof(struct sockaddr_in);
        }
        header.msg_iov = (struct iovec *)FAKE_IOVEC_POINTER;
        header.msg_iovlen = bx->message_iovlen != 0 ? bx->message_iovlen : (size_t)bx->iov_count;
        header.msg_controllen = bx->message_control ? 8 : 0;
        memcpy(local->iov_base, &header, local->iov_len);
        return (ssize_t)local->iov_len;
    }
    if (bx->mmsg_mode && bx->mmsg_addr_short) {
        return 0;
    }
    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    socklen_t length;
    bx->addr_read_seen++;
    uint16_t effective_port = bx->notif_recv_port;
    if (bx->mmsg_hetero && bx->addr_read_seen >= HETEROGENEOUS_FIRST_DIFFERING_READ) {
        effective_port = HETEROGENEOUS_LATER_PORT;
    }
    if (bx->notif_recv_family == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&storage;
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(effective_port);
        inet_pton(AF_INET6, "2001:db8::1", &v6->sin6_addr);
        length = sizeof(*v6);
    } else if (bx->notif_recv_family == AF_UNIX) {
        struct sockaddr_un *un = (struct sockaddr_un *)&storage;
        un->sun_family = AF_UNIX;
        length = sizeof(*un);
        if (bx->unix_path[0] != '\0') {
            strncpy(un->sun_path, bx->unix_path, sizeof(un->sun_path) - 1);
            length = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + strlen(bx->unix_path) + 1);
        }
    } else {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&storage;
        v4->sin_family = AF_INET;
        v4->sin_port = htons(effective_port);
        v4->sin_addr.s_addr = htonl(bx->notif_recv_v4_addr != 0 ? bx->notif_recv_v4_addr : INADDR_LOOPBACK);
        length = sizeof(*v4);
    }
    size_t copy = local->iov_len < length ? local->iov_len : length;
    memcpy(local->iov_base, &storage, copy);
    (void)liovcnt;
    (void)remote;
    return (ssize_t)local->iov_len;
}

int __wrap_socket(int domain, int type, int protocol) {
    (void)type;
    (void)protocol;
    if (bx->socket_fail_family != 0 && domain == bx->socket_fail_family) {
        errno = bx->socket_fail_errno;
        return -1;
    }
    if (bx->socket_result < 0) {
        errno = EMFILE;
        return -1;
    }
    return bx->socket_result;
}

int __wrap_fcntl(int fd, int command, ...) {
    (void)fd;
    bx->fcntl_calls++;
    if (command == F_SETFD || command == F_SETFL) {
        va_list arguments;
        va_start(arguments, command);
        int value = va_arg(arguments, int);
        va_end(arguments);
        *(command == F_SETFD ? &bx->fcntl_setfd_value : &bx->fcntl_setfl_value) = value;
    }
    if (bx->fcntl_fails || (bx->fcntl_fail_at != 0 && bx->fcntl_calls == bx->fcntl_fail_at)) {
        errno = EINVAL;
        return -1;
    }
    return command == F_GETFL ? bx->fcntl_getfl_value : 0;
}

/* Passes every read through, except that one can be interrupted first, for the broker pipe's reader. */
ssize_t __real_read(int fd, void *buffer, size_t count);
ssize_t __wrap_read(int fd, void *buffer, size_t count) {
    if (bx != NULL && bx->read_eintr_once) {
        bx->read_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    return __real_read(fd, buffer, count);
}

int __wrap_listen(int fd, int backlog) {
    bx->listen_calls++;
    bx->last_listen_descriptor = fd;
    bx->last_listen_backlog = backlog;
    if (bx->listen_result != 0) {
        errno = bx->listen_errno;
        return -1;
    }
    return 0;
}

/* Reports the socket's family and port: the arranged port until the guard has bound the socket
 * itself, and the port the kernel picked after. An IPv6 address and scope can be arranged too. */
int __wrap_getsockname(int fd, struct sockaddr *address, socklen_t *length) {
    (void)fd;
    bx->getsockname_calls++;
    if (bx->getsockname_result != 0
        || (bx->getsockname_fail_at != 0 && bx->getsockname_calls == bx->getsockname_fail_at)) {
        errno = ENOTSOCK;
        return -1;
    }
    memset(address, 0, *length);
    address->sa_family = (sa_family_t)bx->getsockname_family;
    uint16_t port = bx->bind_calls > 0 ? bx->bound_port : bx->getsockname_port;
    if (bx->getsockname_family == AF_INET) {
        ((struct sockaddr_in *)address)->sin_port = htons(port);
        *length = sizeof(struct sockaddr_in);
    } else if (bx->getsockname_family == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)address;
        v6->sin6_port = htons(port);
        v6->sin6_scope_id = bx->getsockname_scope_id;
        if (bx->getsockname_v6_address[0] != '\0') {
            inet_pton(AF_INET6, bx->getsockname_v6_address, &v6->sin6_addr);
        }
        *length = sizeof(struct sockaddr_in6);
    }
    return 0;
}

/* Records each socket option the guard sets: the receive filter attached and locked, the device a
 * listener is pinned to and the option that binds without a port, and fails the arranged one. */
int __wrap_setsockopt(int fd, int level, int name, const void *value, socklen_t length) {
    (void)fd;
    bx->setsockopt_calls++;
    bx->last_setsockopt_level = level;
    bx->last_setsockopt_name = name;
    if (level == SOL_SOCKET && name == SO_ATTACH_FILTER) {
        bx->attach_calls++;
        bx->last_attached_length = ((const struct sock_fprog *)value)->len;
    } else if (level == SOL_SOCKET && name == SO_LOCK_FILTER) {
        bx->lock_calls++;
    } else if (level == SOL_SOCKET && name == SO_BINDTODEVICE) {
        snprintf(bx->last_device_set, sizeof(bx->last_device_set), "%.*s", (int)length, (const char *)value);
    } else if (level == IPPROTO_IP && name == IP_BIND_ADDRESS_NO_PORT && *(const int *)value == 0) {
        bx->no_port_cleared++;
    }
    if ((bx->setsockopt_fail_level == level && bx->setsockopt_fail_name == name && name != 0)
        || (bx->setsockopt_fail_at != 0 && bx->setsockopt_calls == bx->setsockopt_fail_at)) {
        errno = bx->setsockopt_errno;
        return -1;
    }
    return 0;
}

/* The bind the guard makes itself before a listener without a port listens. */
int __wrap_bind(int fd, const struct sockaddr *address, socklen_t length) {
    (void)fd;
    (void)length;
    bx->bind_calls++;
    bx->last_bind_family = address->sa_family;
    if (address->sa_family == AF_INET6) {
        bx->last_bind_scope_id = ((const struct sockaddr_in6 *)address)->sin6_scope_id;
    }
    if (bx->bind_result != 0) {
        errno = EADDRINUSE;
        return -1;
    }
    return 0;
}

/* The loopback interface's index, or 0, with ENODEV, for a namespace that has none. */
unsigned int __wrap_if_nametoindex(const char *name) {
    (void)name;
    if (bx->loopback_index == 0) {
        errno = ENODEV;
    }
    return bx->loopback_index;
}

ssize_t __wrap_readlink(const char *path, char *buffer, size_t size) {
    (void)path;
    if (bx->readlink_kind == READLINK_FAILS) {
        errno = EACCES;
        return -1;
    }
    char text[READLINK_TEXT_LENGTH];
    if (bx->readlink_kind == READLINK_PIPE) {
        snprintf(text, sizeof(text), "pipe:[1]");
    } else {
        snprintf(text, sizeof(text), "socket:[%llu]", bx->readlink_inode);
    }
    size_t length = strlen(text);
    if (length > size) {
        length = size;
    }
    memcpy(buffer, text, length);
    return (ssize_t)length;
}

/* Serves the fdinfo file of the command's descriptor from the arranged text, so that no process of
 * this host is ever read, and passes every other file through. */
FILE *__real_fopen(const char *path, const char *mode);
FILE *__wrap_fopen(const char *path, const char *mode) {
    if (bx == NULL || strstr(path, "/fdinfo/") == NULL) {
        return __real_fopen(path, mode);
    }
    snprintf(bx->fdinfo_path, sizeof(bx->fdinfo_path), "%s", path);
    if (bx->fdinfo_text == NULL) {
        errno = ENOENT;
        return NULL;
    }
    return fmemopen((void *)(uintptr_t)bx->fdinfo_text, strlen(bx->fdinfo_text), "r");
}

int __wrap_connect(int fd, const struct sockaddr *address, socklen_t length) {
    bx->last_connect_descriptor = fd;
    bx->connect_calls++;
    if (address != NULL && length >= (socklen_t)sizeof(struct sockaddr_in)) {
        bx->last_connect_family = address->sa_family;
        if (address->sa_family == AF_INET) {
            bx->last_connect_port = ntohs(((const struct sockaddr_in *)address)->sin_port);
        } else if (address->sa_family == AF_INET6) {
            bx->last_connect_port = ntohs(((const struct sockaddr_in6 *)address)->sin6_port);
        }
    }
    if (bx->connect_result == 0) {
        return 0;
    }
    errno = bx->connect_errno;
    return -1;
}

ssize_t __wrap_send(int fd, const void *buffer, size_t length, int flags) {
    (void)fd;
    (void)flags;
    bx->send_calls++;
    if (bx->send_eintr_once) {
        bx->send_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    if (bx->send_fails) {
        errno = ECONNREFUSED;
        return -1;
    }
    if (bx->dns_active) {
        bx->dns_queries++;
        bx->dns_stray_remaining = bx->dns_strays;
        bx->dns_query_length = length < sizeof(bx->dns_query) ? length : sizeof(bx->dns_query);
        memcpy(bx->dns_query, buffer, bx->dns_query_length);
        return (ssize_t)length;
    }
    size_t take = length;
    if (bx->send_short_once && take > 1) {
        bx->send_short_once = 0;
        take = 1;
    }
    if (bx->captured_header_length + take <= sizeof(bx->captured_header)) {
        memcpy(bx->captured_header + bx->captured_header_length, buffer, take);
        bx->captured_header_length += take;
    }
    return (ssize_t)take;
}

/* The datagram the supervisor sends itself: what it was asked to send is recorded, and the answer
 * is the one a case arranged. */
ssize_t __wrap_sendto(int fd, const void *buffer, size_t length, int flags,
                      const struct sockaddr *address, socklen_t address_length) {
    (void)fd;
    if (bx->recvfrom_calls > 0 && length <= sizeof(bx->last_reply)) {
        memcpy(bx->last_reply, buffer, length);
    }
    bx->sendto_calls++;
    bx->last_sendto_length = length;
    bx->last_sendto_flags = flags;
    bx->last_sendto_name_length = address == NULL ? 0 : address_length;
    if (address != NULL && address->sa_family == AF_INET) {
        bx->last_sendto_port = ntohs(((const struct sockaddr_in *)address)->sin_port);
    } else if (address != NULL && address->sa_family == AF_INET6) {
        bx->last_sendto_port = ntohs(((const struct sockaddr_in6 *)address)->sin6_port);
    }
    if (bx->sendto_eintr_once) {
        bx->sendto_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    if (bx->sendto_eagain_first > 0) {
        bx->sendto_eagain_first--;
        errno = EAGAIN;
        return -1;
    }
    if (bx->sendto_result < 0) {
        errno = bx->sendto_errno;
        return -1;
    }
    return bx->sendto_result > 0 ? bx->sendto_result : (ssize_t)length;
}

/* What the name responder receives: nothing at first, because a signal came, then the arranged query,
 * then an error, so the mode ends. */
ssize_t __wrap_recvfrom(int fd, void *buffer, size_t length, int flags, struct sockaddr *from, socklen_t *from_length) {
    (void)fd;
    (void)flags;
    bx->recvfrom_calls++;
    if (bx->recvfrom_calls != 2) {
        errno = bx->recvfrom_calls == 1 ? EINTR : EBADF;
        return -1;
    }
    memset(from, 0, *from_length);
    from->sa_family = AF_INET;
    size_t take = bx->lookup_length < length ? bx->lookup_length : length;
    memcpy(buffer, bx->lookup, take);
    return (ssize_t)take;
}

/* The length of a sent message written back into the command's vector: recorded, in order. */
ssize_t __wrap_process_vm_writev(pid_t pid, const struct iovec *local, unsigned long liovcnt,
                                 const struct iovec *remote, unsigned long riovcnt,
                                 unsigned long flags) {
    (void)pid;
    (void)liovcnt;
    (void)remote;
    (void)riovcnt;
    (void)flags;
    int call = bx->writev_calls++;
    if (bx->writev_fail_at != 0 && call + 1 >= bx->writev_fail_at) {
        errno = EFAULT;
        return -1;
    }
    if (bx->writev_short) {
        return 0;
    }
    if (call < (int)(sizeof(bx->written_lengths) / sizeof(bx->written_lengths[0]))) {
        memcpy(&bx->written_lengths[call], local->iov_base, sizeof(unsigned int));
    }
    return (ssize_t)local->iov_len;
}

/* How long the DNS names in the test answers are: the question, as the query carried it. */
static size_t dns_question_length(void) {
    return bx->dns_query_length - DNS_TEST_HEADER - DNS_TEST_OPT_RECORD;
}

/* Appends one record to a reply: an owner name that points back at the question, the type and
 * class, a time to live and the data. */
static bool dns_use_label_owner = false;
/* When set, the owner of the next records is these bytes, a name written out, not the question. */
static const unsigned char *dns_owner_bytes = NULL;
static size_t dns_owner_length = 0;

static size_t dns_add_record(unsigned char *out, size_t at, uint16_t type, uint16_t klass,
                             const unsigned char *data, size_t data_length) {
    if (dns_owner_bytes != NULL) {
        memcpy(out + at, dns_owner_bytes, dns_owner_length);
        at += dns_owner_length;
    } else if (dns_use_label_owner) {
        size_t name_length = 0;
        while (out[DNS_TEST_HEADER + name_length] != 0) {
            name_length += (size_t)out[DNS_TEST_HEADER + name_length] + 1;
        }
        name_length++;
        memcpy(out + at, out + DNS_TEST_HEADER, name_length);
        at += name_length;
    } else {
        out[at++] = 0xc0;
        out[at++] = DNS_TEST_HEADER;
    }
    out[at++] = (unsigned char)(type >> 8);
    out[at++] = (unsigned char)(type & 0xff);
    out[at++] = (unsigned char)(klass >> 8);
    out[at++] = (unsigned char)(klass & 0xff);
    memset(out + at, 0, 3);
    at += 3;
    out[at++] = 60;
    out[at++] = (unsigned char)(data_length >> 8);
    out[at++] = (unsigned char)(data_length & 0xff);
    memcpy(out + at, data, data_length);
    return at + data_length;
}

/* Builds the answer the case arranged for the query last sent, from that query's own header and
 * question, so that what the guard checks the answer against is what it asked. */
static size_t dns_build_reply(unsigned char *out, size_t size) {
    (void)size;
    int type_index = bx->dns_query[bx->dns_query_length - DNS_TEST_OPT_RECORD - 3] == 28 ? 1 : 0;
    int behaviour = bx->dns_behaviour[type_index];
    uint16_t asked = type_index == 1 ? 28 : 1;
    size_t end = DNS_TEST_HEADER + dns_question_length();
    memcpy(out, bx->dns_query, end);
    out[2] = (unsigned char)(0x80 | (bx->dns_query[2] & 0x01));
    out[3] = 0x80;
    memset(out + 6, 0, 6);
    out[5] = 1;
    size_t at = end;
    unsigned int answers = 0;
    uint16_t klass = bx->dns_record_class != 0 ? (uint16_t)bx->dns_record_class : 1;
    dns_use_label_owner = behaviour == DNS_LABEL_OWNER;
    unsigned char v4_first[4] = { 192, 0, 2, 1 };
    unsigned char v4_second[4] = { 192, 0, 2, 2 };
    unsigned char v6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    switch (behaviour) {
    case DNS_NXDOMAIN:
        out[3] = 0x83;
        break;
    case DNS_SERVFAIL:
        out[3] = 0x82;
        break;
    case DNS_TRUNCATED:
        out[2] |= 0x02;
        break;
    case DNS_WRONG_ID:
        out[0] ^= 0xff;
        break;
    case DNS_WRONG_QUESTION:
        out[DNS_TEST_HEADER + 1] ^= 0x01;
        break;
    case DNS_NOT_A_RESPONSE:
        out[2] &= (unsigned char)~0x80;
        break;
    case DNS_NONSTANDARD_OPCODE:
        out[2] |= 0x10;
        break;
    case DNS_TWO_QUESTIONS:
        out[5] = 2;
        break;
    case DNS_MANY:
        for (unsigned char index = 0; index < 20; index++) {
            unsigned char v4[4] = { 198, 51, 100, (unsigned char)(index + 1) };
            unsigned char many6[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (unsigned char)(index + 1) };
            at = asked == 1 ? dns_add_record(out, at, 1, 1, v4, sizeof(v4))
                            : dns_add_record(out, at, 28, 1, many6, sizeof(many6));
            answers++;
        }
        break;
    case DNS_ALIAS: {
        unsigned char alias[] = { 5, 'a', 'l', 'i', 'a', 's', 0 };
        at = dns_add_record(out, at, 5, 1, alias, sizeof(alias));
        answers++;
        dns_owner_bytes = alias;
        dns_owner_length = sizeof(alias);
        at = asked == 1 ? dns_add_record(out, at, 1, 1, v4_first, sizeof(v4_first))
                        : dns_add_record(out, at, 28, 1, v6, sizeof(v6));
        dns_owner_bytes = NULL;
        answers++;
        break;
    }
    case DNS_FOREIGN_OWNER: {
        unsigned char other[] = { 5, 'o', 't', 'h', 'e', 'r', 0 };
        dns_owner_bytes = other;
        dns_owner_length = sizeof(other);
        at = asked == 1 ? dns_add_record(out, at, 1, 1, v4_first, sizeof(v4_first))
                        : dns_add_record(out, at, 28, 1, v6, sizeof(v6));
        dns_owner_bytes = NULL;
        answers++;
        break;
    }
    case DNS_ALIAS_CHAIN: {
        unsigned char first_alias[] = { 3, 'o', 'n', 'e', 0 };
        unsigned char second_alias[] = { 3, 't', 'w', 'o', 0 };
        dns_owner_bytes = second_alias;
        dns_owner_length = sizeof(second_alias);
        at = asked == 1 ? dns_add_record(out, at, 1, 1, v4_first, sizeof(v4_first))
                        : dns_add_record(out, at, 28, 1, v6, sizeof(v6));
        dns_owner_bytes = first_alias;
        dns_owner_length = sizeof(first_alias);
        at = dns_add_record(out, at, 5, 1, second_alias, sizeof(second_alias));
        dns_owner_bytes = NULL;
        at = dns_add_record(out, at, 5, 1, first_alias, sizeof(first_alias));
        answers += 3;
        break;
    }
    case DNS_ALIAS_LOOP: {
        unsigned char first_alias[] = { 3, 'o', 'n', 'e', 0 };
        unsigned char second_alias[] = { 3, 't', 'w', 'o', 0 };
        at = dns_add_record(out, at, 5, 1, first_alias, sizeof(first_alias));
        dns_owner_bytes = first_alias;
        dns_owner_length = sizeof(first_alias);
        at = dns_add_record(out, at, 5, 1, second_alias, sizeof(second_alias));
        dns_owner_bytes = second_alias;
        dns_owner_length = sizeof(second_alias);
        at = dns_add_record(out, at, 5, 1, first_alias, sizeof(first_alias));
        dns_owner_bytes = NULL;
        answers += 3;
        break;
    }
    case DNS_ALIAS_DEEP: {
        unsigned char names[11][5];
        for (unsigned char index = 0; index < 11; index++) {
            names[index][0] = 3;
            names[index][1] = 'n';
            names[index][2] = (unsigned char)('a' + index);
            names[index][3] = 'x';
            names[index][4] = 0;
        }
        at = dns_add_record(out, at, 5, 1, names[0], 5);
        for (int index = 0; index < 10; index++) {
            dns_owner_bytes = names[index];
            dns_owner_length = 5;
            at = dns_add_record(out, at, 5, 1, names[index + 1], 5);
        }
        dns_owner_bytes = names[10];
        at = asked == 1 ? dns_add_record(out, at, 1, 1, v4_first, sizeof(v4_first))
                        : dns_add_record(out, at, 28, 1, v6, sizeof(v6));
        dns_owner_bytes = NULL;
        answers += 12;
        break;
    }
    case DNS_ALIAS_TARGET_CUT: {
        unsigned char cut_target[] = { 40, 'a', 'b' };
        at = dns_add_record(out, at, 5, 1, cut_target, sizeof(cut_target));
        answers++;
        break;
    }
    case DNS_OWNER_WITH_DOT: {
        unsigned char dotted[] = { 12, 'e', 'x', 'a', 'm', 'p', 'l', 'e', '.', 't', 'e', 's', 't', 0 };
        dns_owner_bytes = dotted;
        dns_owner_length = sizeof(dotted);
        at = asked == 1 ? dns_add_record(out, at, 1, 1, v4_first, sizeof(v4_first))
                        : dns_add_record(out, at, 28, 1, v6, sizeof(v6));
        dns_owner_bytes = NULL;
        answers++;
        break;
    }
    case DNS_OWNER_WITH_ZERO: {
        unsigned char zeroed[] = { 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 9, 't', 'e', 's', 't', 0, 'e', 'v', 'i', 'l', 0 };
        dns_owner_bytes = zeroed;
        dns_owner_length = sizeof(zeroed);
        at = asked == 1 ? dns_add_record(out, at, 1, 1, v4_first, sizeof(v4_first))
                        : dns_add_record(out, at, 28, 1, v6, sizeof(v6));
        dns_owner_bytes = NULL;
        answers++;
        break;
    }
    case DNS_TOO_MANY_RECORDS:
        for (int index = 0; index < 65; index++) {
            at = asked == 1 ? dns_add_record(out, at, 1, 1, v4_first, sizeof(v4_first))
                            : dns_add_record(out, at, 28, 1, v6, sizeof(v6));
            answers++;
        }
        break;
    case DNS_OTHER_TYPE:
        at = asked == 1 ? dns_add_record(out, at, 28, 1, v6, sizeof(v6))
                        : dns_add_record(out, at, 1, 1, v4_first, sizeof(v4_first));
        answers++;
        at = asked == 1 ? dns_add_record(out, at, 1, klass, v4_first, sizeof(v4_first))
                        : dns_add_record(out, at, 28, klass, v6, sizeof(v6));
        answers++;
        break;
    case DNS_FOREIGN_CLASS:
        at = asked == 1 ? dns_add_record(out, at, 1, 3, v4_first, sizeof(v4_first))
                        : dns_add_record(out, at, 28, 3, v6, sizeof(v6));
        answers++;
        at = asked == 1 ? dns_add_record(out, at, 1, 1, v4_second, sizeof(v4_second))
                        : dns_add_record(out, at, 28, 1, v6, sizeof(v6));
        answers++;
        break;
    case DNS_LABEL_OWNER:
    case DNS_NORMAL:
        if (asked == 1) {
            at = dns_add_record(out, at, 1, klass, v4_first, sizeof(v4_first));
            at = dns_add_record(out, at, 1, klass, v4_second, sizeof(v4_second));
            answers = 2;
        } else {
            at = dns_add_record(out, at, 28, klass, v6, sizeof(v6));
            answers = 1;
        }
        break;
    default:
        break;
    }
    out[6] = (unsigned char)(answers >> 8);
    out[7] = (unsigned char)(answers & 0xff);
    if (bx->dns_count_override >= 0) {
        out[7] = (unsigned char)bx->dns_count_override;
    }
    if (bx->dns_poke_offset >= 0) {
        out[end + (size_t)bx->dns_poke_offset] = (unsigned char)bx->dns_poke_value;
        out[end + (size_t)bx->dns_poke_offset + 1] = (unsigned char)bx->dns_poke_second;
    }
    if (bx->dns_cut_to > 0 && (size_t)bx->dns_cut_to < at) {
        at = (size_t)bx->dns_cut_to;
    }
    return at;
}

/* The wrapped recv, for the resolve mode: first any packets that are not the answer, then the
 * answer the case arranged. */
ssize_t __wrap_recv(int fd, void *buffer, size_t length, int flags) {
    (void)fd;
    (void)flags;
    if (bx->recv_fails) {
        errno = ECONNREFUSED;
        return -1;
    }
    unsigned char reply[1500];
    size_t reply_length = dns_build_reply(reply, sizeof(reply));
    if (bx->dns_stray_remaining > 0) {
        bx->dns_stray_remaining--;
        reply[0] ^= 0xff;
    }
    size_t take = reply_length < length ? reply_length : length;
    memcpy(buffer, reply, take);
    return (ssize_t)take;
}

/* The id every query carries, so a case can build the answer that matches it or one that does not, in the
 * first two bytes, and then bytes that differ from call to call, so two tokens never share their random
 * part. A case can have it fail, be interrupted once, or fill one byte once. */
ssize_t __wrap_getrandom(void *buffer, size_t length, unsigned int flags) {
    (void)flags;
    bx->getrandom_calls++;
    if (bx->getrandom_fails) {
        errno = EAGAIN;
        return -1;
    }
    if (bx->getrandom_eintr_once) {
        bx->getrandom_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    if (bx->getrandom_short_once && length > 1) {
        bx->getrandom_short_once = 0;
        length = 1;
    }
    uint16_t id = FAKE_DNS_ID;
    unsigned char *bytes = buffer;
    for (size_t index = 0; index < length; index++) {
        bytes[index] = (unsigned char)(bx->getrandom_calls * 31 + (int)index);
    }
    memcpy(buffer, &id, length < sizeof(id) ? length : sizeof(id));
    return (ssize_t)length;
}

/* Grows a block as libc does, unless a case has it fail. */
void *__real_realloc(void *block, size_t size);
void *__wrap_realloc(void *block, size_t size) {
    if (bx != NULL && bx->realloc_fails) {
        return NULL;
    }
    return __real_realloc(block, size);
}

/* Reads the clock as libc does, unless a case has one call of it fail. */
int __real_clock_gettime(clockid_t clock, struct timespec *now);
int __wrap_clock_gettime(clockid_t clock, struct timespec *now) {
    if (bx != NULL) {
        bx->clock_calls++;
        if (bx->clock_fail_at != 0 && bx->clock_calls == bx->clock_fail_at) {
            errno = EINVAL;
            return -1;
        }
    }
    return __real_clock_gettime(clock, now);
}

/* The supervise loop waits for POLLIN: hand out a readable turn for each arranged
 * service, an EINTR to exercise the retry, or a poll error, then a hangup that ends
 * the loop. */
static int supervise_loop_poll(struct pollfd *fds) {
    fds[1].revents = bx->broker_revents;
    bx->broker_revents = 0;
    if (bx->supervise_poll_eintr_once) {
        bx->supervise_poll_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    if (bx->supervise_services > 0) {
        bx->supervise_services--;
        fds[0].revents = POLLIN;
        return 1;
    }
    if (bx->supervise_poll_error) {
        bx->supervise_poll_error = 0;
        errno = EBADF;
        return -1;
    }
    fds[0].revents = POLLHUP;
    return 1;
}

/* The wait for the broker's lines once supervision is over waits on the one pipe with ppoll: it records
 * the timeout it was given and whether SIGTERM was blocked as the wait began and let in by its mask,
 * writes a line into the pipe first when a case arranged one, so a line can arrive after the wait
 * began, can then be interrupted once (with a SIGTERM delivered to the supervisor first), fail, or report
 * a hangup, and otherwise really waits on the pipe. */
int __real_ppoll(struct pollfd *fds, nfds_t count, const struct timespec *timeout, const sigset_t *mask);
int __wrap_ppoll(struct pollfd *fds, nfds_t count, const struct timespec *timeout, const sigset_t *mask) {
    sigset_t current;
    sigprocmask(SIG_BLOCK, NULL, &current);
    bx->settle_poll_calls++;
    bx->settle_poll_last_timeout = (int)(timeout->tv_sec * 1000 + timeout->tv_nsec / 1000000);
    bx->settle_signal_blocked = sigismember(&current, SIGTERM);
    bx->settle_mask_admits = !sigismember(mask, SIGTERM);
    if (bx->settle_line_fd != 0) {
        ssize_t wrote = write(bx->settle_line_fd, bx->settle_line, strlen(bx->settle_line));
        (void)wrote;
        if (bx->settle_close_after_write) {
            close(bx->settle_line_fd);
        }
        bx->settle_line_fd = 0;
    }
    if (bx->settle_poll_eintr_once) {
        bx->settle_poll_eintr_once = 0;
        if (bx->settle_poll_signal && bx->signal_handler[SIGTERM] != nullptr) {
            bx->signal_handler[SIGTERM](SIGTERM);
        }
        errno = EINTR;
        return -1;
    }
    if (bx->settle_poll_error) {
        errno = EBADF;
        return -1;
    }
    if (bx->settle_poll_hangup) {
        fds[0].revents = POLLHUP;
        return 1;
    }
    return __real_ppoll(fds, count, timeout, mask);
}

/* connect_within_deadline waits for POLLOUT. */
static int connect_deadline_poll(struct pollfd *fds) {
    if (bx->poll_eintr_once) {
        bx->poll_eintr_once = 0;
        errno = EINTR;
        return -1;
    }
    if (bx->poll_result <= 0) {
        if (bx->poll_result < 0) {
            errno = ECONNREFUSED;
        }
        return bx->poll_result;
    }
    fds[0].revents = bx->poll_revents;
    return bx->poll_result;
}

int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout) {
    (void)timeout;
    (void)count;
    bx->poll_calls++;
    if (bx->dns_active) {
        int type_index = bx->dns_query[bx->dns_query_length - DNS_TEST_OPT_RECORD - 3] == 28 ? 1 : 0;
        if (bx->dns_behaviour[type_index] == DNS_SILENT) {
            return 0;
        }
        fds[0].revents = POLLIN;
        return 1;
    }
    if (fds[0].events & POLLIN) {
        return supervise_loop_poll(fds);
    }
    return connect_deadline_poll(fds);
}

int __wrap_getsockopt(int fd, int level, int name, void *value, socklen_t *length) {
    (void)fd;
    if (level == SOL_SOCKET && name == SO_BINDTODEVICE) {
        if (bx->device_read_fails) {
            errno = EINVAL;
            return -1;
        }
        snprintf(value, *length, "%s", bx->bound_device);
        *length = (socklen_t)strlen(bx->bound_device) + 1;
        return 0;
    }
    if (bx->getsockopt_result != 0) {
        errno = EINVAL;
        return -1;
    }
    int *out = value;
    *out = bx->getsockopt_so_error;
    *length = sizeof(int);
    return 0;
}

/* Stands in for the seccomp notification ioctls. For a connect notification the address
 * argument is FAKE_ADDRESS_POINTER, which is never dereferenced here. */
int __wrap_ioctl(int fd, unsigned long request, ...) {
    (void)fd;
    va_list arguments;
    va_start(arguments, request);
    void *argument = va_arg(arguments, void *);
    va_end(arguments);
    if (request == SECCOMP_IOCTL_NOTIF_RECV) {
        if (bx->notif_recv_result != 0) {
            errno = ENOENT;
            return -1;
        }
        struct seccomp_notif *req = argument;
        req->id = FAKE_NOTIFICATION_ID;
        req->pid = FAKE_COMMAND_PID;
        req->data.nr = bx->notif_recv_nr;
        req->data.arch = bx->notif_recv_arch != 0 ? bx->notif_recv_arch : GUARD_NATIVE_AUDIT_ARCH;
        uint64_t address_length = bx->notif_recv_family == AF_INET6 ? sizeof(struct sockaddr_in6)
                                                                    : sizeof(struct sockaddr_in);
        req->data.args[0] = bx->notif_recv_target_fd;
        if (bx->notif_recv_nr == __NR_socket) {
            req->data.args[0] = (uint64_t)bx->notif_socket_domain;
            req->data.args[1] = (uint64_t)bx->notif_socket_type;
            req->data.args[2] = (uint64_t)bx->notif_socket_protocol;
        } else if (bx->notif_recv_nr == __NR_sendto) {
            req->data.args[1] = FAKE_DATA_POINTER;
            req->data.args[2] = bx->sendto_length;
            req->data.args[3] = bx->notif_send_flags;
            req->data.args[4] = bx->notif_recv_family == 0 ? 0 : FAKE_ADDRESS_POINTER;
            req->data.args[5] = bx->notif_recv_family == 0 ? 0
                                : (bx->sendto_address_length != 0 ? bx->sendto_address_length : address_length);
        } else if (bx->notif_recv_nr == __NR_sendmmsg) {
            req->data.args[1] = FAKE_ADDRESS_POINTER;
            req->data.args[2] = bx->mmsg_vlen_zero ? 0 : (bx->mmsg_count ? bx->mmsg_count : 1);
            req->data.args[3] = bx->notif_send_flags;
        } else if (bx->notif_recv_nr == __NR_sendmsg) {
            req->data.args[1] = FAKE_ADDRESS_POINTER;
            req->data.args[2] = bx->notif_send_flags;
        } else if (bx->notif_recv_nr == __NR_listen) {
            req->data.args[0] = bx->notif_recv_target_fd;
            req->data.args[1] = (uint64_t)bx->notif_listen_backlog;
        } else if (bx->notif_recv_nr == __NR_setsockopt) {
            req->data.args[0] = bx->notif_recv_target_fd;
            req->data.args[1] = (uint64_t)bx->notif_option_level;
            req->data.args[2] = (uint64_t)bx->notif_option_name;
        } else {
            req->data.args[0] = bx->notif_recv_target_fd;
            req->data.args[1] = FAKE_ADDRESS_POINTER;
            req->data.args[2] = address_length;
        }
        return 0;
    }
    if (request == SECCOMP_IOCTL_NOTIF_ID_VALID) {
        bx->id_valid_seen++;
        if (bx->id_valid_fail_at != 0 && bx->id_valid_seen == bx->id_valid_fail_at) {
            return -1;
        }
        return bx->notif_id_valid_result;
    }
    if (request == SECCOMP_IOCTL_NOTIF_ADDFD) {
        bx->addfd_calls++;
        bx->addfd_newfd_flags = ((const struct seccomp_notif_addfd *)argument)->newfd_flags;
        if (bx->notif_addfd_result != 0) {
            errno = bx->notif_addfd_result == FAKE_FAILS_TARGET_GONE ? ENOENT : EINVAL;
            return -1;
        }
        return FAKE_ADDFD_DESCRIPTOR;
    }
    if (request == SECCOMP_IOCTL_NOTIF_SEND) {
        struct seccomp_notif_resp *resp = argument;
        bx->last_answer_error = resp->error;
        bx->last_answer_val = resp->val;
        bx->last_answer_flags = resp->flags;
        bx->answers++;
        if (bx->notif_send_eintr > 0) {
            bx->notif_send_eintr--;
            errno = EINTR;
            return -1;
        }
        if (bx->notif_send_result != 0) {
            errno = bx->notif_send_result == FAKE_FAILS_TARGET_GONE ? ENOENT : EPIPE;
            return -1;
        }
        return 0;
    }
    errno = ENOTTY;
    return -1;
}

/* -------------------------------------------------------------- the harness */

static int passed = 0;
static int failed = 0;

static void check(const char *what, bool condition) {
    if (condition) {
        printf("ok    %s\n", what);
        passed++;
    } else {
        printf("FAIL  %s\n", what);
        failed++;
    }
}

pid_t __real_waitpid(pid_t pid, int *status, int options);

/* Runs the guard's main in a forked child of the test, with argv, and returns the
 * child's exit code. The guard's own fork is wrapped, so the child does not fork
 * again; this fork only isolates the exit() the guard makes on a setup failure. */
static int run_main(char *const argv[]) {
    int count = 0;
    while (argv[count] != NULL) {
        count++;
    }
    pid_t child = __real_fork();
    if (child == 0) {
        _exit(sut_main(count, (char **)argv));
    }
    int status = 0;
    __real_waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* The exit status signals_taken_and_passed_on answers when every signal was taken, passed on while the
 * command existed, and no longer passed on once it was reaped. */
static constexpr int SIGNALS_PASSED_ON = 42;

/* Runs the guard's main in a forked child of the test, as run_main does, with the four signals delivered to
 * the supervisor at the moment it reaps the command, and then, in that same child because the command it
 * remembers is that child's own, delivers them once more after main has returned. Answers SIGNALS_PASSED_ON
 * when the first delivery made one kill of the command for each signal, and the second made none, since the
 * command was gone by then and its number may belong to another process; 1 otherwise. */
static int signals_taken_and_passed_on(char *const argv[]) {
    constexpr unsigned int WANTED = (1u << SIGTERM) | (1u << SIGHUP) | (1u << SIGINT) | (1u << SIGQUIT);
    int count = 0;
    while (argv[count] != NULL) {
        count++;
    }
    bx->signals_at_reap = 1;
    pid_t child = __real_fork();
    if (child == 0) {
        sut_main(count, (char **)argv);
        if (bx->kill_calls != 4 || bx->last_kill_pid != FAKE_CHILD_PID || bx->kill_signal_mask != WANTED) {
            _exit(1);
        }
        for (int number = 1; number < SIGNAL_SLOTS; number++) {
            if (bx->signal_handler[number] != nullptr) {
                bx->signal_handler[number](number);
            }
        }
        _exit(bx->kill_calls == 4 ? SIGNALS_PASSED_ON : 1);
    }
    int status = 0;
    __real_waitpid(child, &status, 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : -1;
}

/* --------------------------------------------------------- the logic tests */

/* How far the over-long host runs past MAXIMUM_HOST. */
static constexpr size_t OVERLONG_HOST_EXCESS = 8;

/* How many rules more than MAXIMUM_RULES are offered to the full table. */
static constexpr size_t RULE_TABLE_OVERFLOW = 4;

/* A normal exit's code sits in the second byte of a wait status. */
static constexpr int WAIT_STATUS_EXIT_CODE_SHIFT = 8;

/* The low byte of a stopped child's wait status: neither an exit nor a signal. */
static constexpr int WAIT_STATUS_STOPPED = 0x7f;

/* A command killed by a signal is reported as this plus the signal's number. */
static constexpr int SIGNAL_EXIT_CODE_BASE = 128;

static void test_rule_parsing(void) {
    reset_behaviour();
    char path[] = "/tmp/phobos-guard-rules.XXXXXX";
    int fd = mkstemp(path);
    dprintf(fd, "127.0.0.1 443\nexample.com *\nloner\n%s bad\n* 8080\n", "junk");
    close(fd);
    check("a rules file loads", load_rules(path));
    unlink(path);
    check("the three well-formed rules were kept", connect_rules_count_for_tests() == 3);

    reset_behaviour();
    check("a null path is no rules and no error", load_rules(NULL));
    check("an absent file is no rules and no error", load_rules("/tmp/phobos-guard-absent.XXXX"));
    check("an unreadable file refuses (not ENOENT)", !load_rules("/dev/null/impossible"));

    reset_behaviour();
    remember_rule("h", "0", false);
    remember_rule("h", "70000", false);
    remember_rule("h", "notanumber", false);
    check("port zero, out of range and non-numeric are dropped", connect_rules_count_for_tests() == 0);
    char big[MAXIMUM_HOST + OVERLONG_HOST_EXCESS];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\0';
    remember_rule(big, "443", false);
    check("an over-long host is dropped", connect_rules_count_for_tests() == 0);
    remember_rule("*.example.org", "443", false);
    remember_rule("a*b.example", "443", true);
    remember_rule("name.*", "443", false);
    remember_rule("*/8", "443", false);
    check("a wildcard host name is dropped for either transport", connect_rules_count_for_tests() == 0);
    remember_rule("*", "443", false);
    check("the bare star host is kept", connect_rules_count_for_tests() == 1);
    reset_behaviour();
    remember_rule("256.1.1.1", "443", false);
    remember_rule("1.2.3", "443", false);
    remember_rule("127.1", "443", false);
    remember_rule("2130706433", "443", false);
    remember_rule("::1::2", "443", false);
    remember_rule("fe80::1%eth0", "443", true);
    remember_rule("1.2.3.4.5", "443", false);
    check("a host written like an address that is not one is dropped, never read as a host name", connect_rules_count_for_tests() == 0);
    remember_rule("1password.example", "443", false);
    remember_rule("cafe.example", "443", false);
    remember_rule("10.0.0.0/8", "443", false);
    remember_rule("::1", "443", false);
    remember_rule("127.0.0.1", "443", false);
    check("a host name that holds digits, an address, a range and an IPv6 address are kept", connect_rules_count_for_tests() == 5);
    reset_behaviour();
    for (size_t i = 0; i < MAXIMUM_RULES + RULE_TABLE_OVERFLOW; i++) {
        remember_rule("127.0.0.1", "443", false);
    }
    check("the rule table does not overflow", connect_rules_count_for_tests() == MAXIMUM_RULES);
}

static bool permits_v4(const char *ip, uint16_t port) {
    struct in_addr address;
    inet_pton(AF_INET, ip, &address);
    return connection_permitted(AF_INET, &address, port, false);
}

static void test_policy_matching(void) {
    reset_behaviour();
    check("an empty allow-list denies every connect", !permits_v4("9.9.9.9", 443));

    reset_behaviour();
    remember_rule("256.1.1.1", "443", false);
    check("a rule for an address that is not one admits no address, not every address on its port", !permits_v4("127.0.0.9", 443));

    reset_behaviour();
    remember_rule("127.0.0.1", "443", false);
    check("an allow-listed IP and port is permitted", permits_v4("127.0.0.1", 443));
    check("the same IP on another port is refused", !permits_v4("127.0.0.1", 444));
    check("another IP on the allowed port is refused", !permits_v4("127.0.0.2", 443));

    reset_behaviour();
    remember_rule("example.com", "8080", false);
    check("a hostname rule permits any host on its port", permits_v4("9.9.9.9", 8080));
    check("a hostname rule refuses another port", !permits_v4("9.9.9.9", 80));

    reset_behaviour();
    remember_rule("*.example.org", "443", false);
    check("a wildcard host name permits nothing, not every host on its port", !permits_v4("9.9.9.9", 443));

    reset_behaviour();
    remember_rule("localhost", "*", false);
    check("localhost matches a loopback address", permits_v4("127.0.0.5", 12345));
    check("localhost refuses a non-loopback address", !permits_v4("8.8.8.8", 12345));

    reset_behaviour();
    remember_rule("*", "443", false);
    check("a wildcard host rests on the port", permits_v4("8.8.8.8", 443));

    reset_behaviour();
    remember_rule("::1", "443", false);
    struct in6_addr loop;
    inet_pton(AF_INET6, "::1", &loop);
    check("an IPv6 literal matches its address", connection_permitted(AF_INET6, &loop, 443, false));
    struct in6_addr other;
    inet_pton(AF_INET6, "2001:db8::2", &other);
    check("an IPv6 literal refuses another address", !connection_permitted(AF_INET6, &other, 443, false));

    reset_behaviour();
    remember_rule("2001:db8::1", "443", false);
    check("an IPv6 literal refuses yet another address",
          !connection_permitted(AF_INET6, &loop, 443, false));
    struct in_addr v4;
    inet_pton(AF_INET, "127.0.0.1", &v4);
    check("an IPv6 literal rule does not match an IPv4 destination",
          !connection_permitted(AF_INET, &v4, 443, false));

    reset_behaviour();
    remember_rule("1.2.3.4", "443", false);
    struct in6_addr any6;
    inet_pton(AF_INET6, "2001:db8::1", &any6);
    check("an IPv4 literal rule does not match an IPv6 destination",
          !connection_permitted(AF_INET6, &any6, 443, false));
}

static bool permits_v6(const char *ip, uint16_t port) {
    struct in6_addr address;
    inet_pton(AF_INET6, ip, &address);
    return connection_permitted(AF_INET6, &address, port, false);
}

static bool permits_mapped_udp(const char *ip, uint16_t port) {
    struct in6_addr address;
    inet_pton(AF_INET6, ip, &address);
    return connection_permitted(AF_INET6, &address, port, true);
}

/* An IPv4-mapped destination is the IPv4 endpoint it maps, so the rules that name that endpoint cover it
 * and no rule covers more through it. Both directions: what a loopback or IPv4 literal rule admits as
 * IPv4 it admits mapped, on the same ports, and a mapped destination outside what a rule names stays
 * refused, as does one on another port or another transport. */
static void test_mapped_ipv4_destinations(void) {
    reset_behaviour();
    remember_rule("localhost", "*", false);
    check("localhost admits ::ffff:127.0.0.1 on any port", permits_v6("::ffff:127.0.0.1", 12345));
    check("localhost admits ::ffff:127.9.9.9, as it admits 127.9.9.9", permits_v6("::ffff:127.9.9.9", 12345) && permits_v4("127.9.9.9", 12345));
    check("localhost still refuses ::ffff:10.0.0.1", !permits_v6("::ffff:10.0.0.1", 12345));
    check("localhost still refuses ::ffff:8.8.8.8, as it refuses 8.8.8.8", !permits_v6("::ffff:8.8.8.8", 12345) && !permits_v4("8.8.8.8", 12345));
    check("localhost still admits ::1 and refuses an IPv6 destination that only ends like loopback",
          permits_v6("::1", 1) && !permits_v6("2001:db8::7f00:1", 1));

    /* Only the mapped spelling is the IPv4 endpoint. Every other IPv6 address that carries 7f00:1 in its last
     * 32 bits is another destination and stays refused: the IPv4-compatible and SIIT forms, NAT64, a
     * documentation prefix, and addresses that match the mapped prefix only in part. */
    static const char *const lookalikes[] = {
        "::7f00:1", "::ffff:0:7f00:1", "64:ff9b::7f00:1", "2001:db8::ffff:7f00:1", "1::ffff:7f00:1",
        "0:0:0:1:0:ffff:7f00:1", "0:0:0:0:1:ffff:7f00:1", "fe80::ffff:7f00:1", "100::ffff:7f00:1",
    };
    for (size_t index = 0; index < sizeof(lookalikes) / sizeof(lookalikes[0]); index++) {
        reset_behaviour();
        remember_rule("localhost", "*", false);
        remember_rule("127.0.0.1", "*", false);
        remember_rule("localhost", "*", true);
        remember_rule("127.0.0.1", "*", true);
        check("a look-alike of the mapped loopback is refused over TCP and UDP",
              !permits_v6(lookalikes[index], 80) && !permits_mapped_udp(lookalikes[index], 80));
    }

    reset_behaviour();
    remember_rule("127.0.0.1", "*", false);
    check("an IPv4 literal on any port admits its mapped spelling", permits_v6("::ffff:127.0.0.1", 40000));
    check("an IPv4 literal refuses another address in the mapped spelling", !permits_v6("::ffff:127.0.0.2", 40000));
    check("an IPv4 literal refuses a mapped address of another block", !permits_v6("::ffff:10.0.0.1", 40000));

    reset_behaviour();
    remember_rule("127.0.0.1", "80", false);
    check("an IPv4 literal with a port admits the mapped spelling on that port", permits_v6("::ffff:127.0.0.1", 80));
    check("and refuses the mapped spelling on a port no rule names", !permits_v6("::ffff:127.0.0.1", 81));
    check("and the same mapped destination over UDP, which no rule names", !permits_mapped_udp("::ffff:127.0.0.1", 80));

    reset_behaviour();
    remember_rule("127.0.0.1", "80", true);
    check("a UDP rule admits the mapped spelling over UDP", permits_mapped_udp("::ffff:127.0.0.1", 80));
    check("and not over TCP", !permits_v6("::ffff:127.0.0.1", 80));

    reset_behaviour();
    remember_rule("::ffff:127.0.0.1", "80", false);
    check("an IPv6 literal that is a mapped address still admits that address", permits_v6("::ffff:127.0.0.1", 80));
    check("and still does not admit the IPv4 spelling it was not written for", !permits_v4("127.0.0.1", 80));

    reset_behaviour();
    remember_rule("::ffff:10.0.0.0/104", "80", false);
    check("a mapped range still admits a mapped address inside it", permits_v6("::ffff:10.1.2.3", 80));
    check("and refuses a mapped address outside it", !permits_v6("::ffff:11.1.2.3", 80));

    reset_behaviour();
    remember_rule("*", "443", false);
    check("a wildcard host still rests on the port for a mapped destination", permits_v6("::ffff:8.8.8.8", 443) && !permits_v6("::ffff:8.8.8.8", 80));

    reset_behaviour();
    remember_rule("example.com", "8080", false);
    check("a host name rule still rests on its port for a mapped destination", permits_v6("::ffff:9.9.9.9", 8080) && !permits_v6("::ffff:9.9.9.9", 80));

    struct in6_addr unspecified_mapped;
    inet_pton(AF_INET6, "::ffff:0.0.0.0", &unspecified_mapped);
    check("a mapped address is loopback exactly when the IPv4 address is", address_is_loopback(AF_INET6, &(struct in6_addr){ .s6_addr = { [10] = 0xff, [11] = 0xff, [12] = 127, [15] = 1 } })
          && !address_is_loopback(AF_INET6, &unspecified_mapped));
}

static void test_connect_ranges(void) {
    reset_behaviour();
    remember_rule("104.16.0.0/12", "443", false);
    check("the range table kept the rule", connect_rules_count_for_tests() == 1);
    check("an IPv4 address inside the range on its port is permitted",
          permits_v4("104.16.5.5", 443));
    check("an IPv4 address inside the range on another port is refused",
          !permits_v4("104.16.5.5", 80));
    check("an IPv4 address outside the range is refused", !permits_v4("8.8.8.8", 443));

    reset_behaviour();
    remember_rule("127.0.0.1/32", "443", false);
    check("a /32 range matches exactly its address", permits_v4("127.0.0.1", 443));
    check("a /32 range refuses the neighbouring address", !permits_v4("127.0.0.2", 443));

    reset_behaviour();
    remember_rule("2001:db8::/32", "443", false);
    check("an IPv6 address inside the range is permitted", permits_v6("2001:db8::5", 443));
    check("an IPv6 address outside the range is refused", !permits_v6("2001:dead::5", 443));

    reset_behaviour();
    remember_rule("10.0.0.0/33", "443", false);
    remember_rule("10.0.0.0/0", "443", false);
    remember_rule("10.0.0.0/x", "443", false);
    remember_rule("nothost/8", "443", false);
    check("a malformed range is dropped", connect_rules_count_for_tests() == 0);

    reset_behaviour();
    remember_rule("::ffff:104.16.0.0/12", "443", false);
    check("an IPv4-mapped range with too short a prefix is dropped",
          connect_rules_count_for_tests() == 0);

    reset_behaviour();
    remember_rule("::ffff:104.16.0.0/108", "443", false);
    check("an IPv4-mapped range with a long-enough prefix is kept", connect_rules_count_for_tests() == 1);
    check("the mapped range matches an in-range IPv4 address", permits_v4("104.16.5.5", 443));
    check("the mapped range refuses an out-of-range IPv4 address", !permits_v4("8.8.8.8", 443));

    reset_behaviour();
    remember_rule("104.16.0.0/12", "*", false);
    check("an any-port range permits an in-range address on any port",
          permits_v4("104.16.5.5", 12345));
    check("an any-port range refuses an out-of-range address", !permits_v4("8.8.8.8", 12345));

    reset_behaviour();
    remember_rule("192.0.2.10", "*", false);
    check("an any-port address rule permits its address on any port", permits_v4("192.0.2.10", 12345));
    check("an any-port address rule refuses another address", !permits_v4("192.0.2.11", 12345));

    reset_behaviour();
    remember_rule("example.org", "*", false);
    check("an any-port name rule leaves the host to the broker on any port", permits_v4("9.9.9.9", 12345));

    reset_behaviour();
    remember_rule("*", "*", false);
    check("an any-port star permits any address on any port", permits_v4("9.9.9.9", 12345));
    struct in_addr datagram_peer;
    inet_pton(AF_INET, "9.9.9.9", &datagram_peer);
    check("and leaves the other transport closed",
          !connection_permitted(AF_INET, &datagram_peer, 12345, true));

    struct in6_addr network;
    struct in6_addr probe;
    memset(&network, 0, sizeof(network));
    memset(&probe, 0, sizeof(probe));
    check("a non-positive prefix matches nothing", !address_within(&probe, &network, 0));
    check("a prefix past the address width matches nothing", !address_within(&probe, &network, 200));

    struct connect_rule range_rule;
    memset(&range_rule, 0, sizeof(range_rule));
    range_rule.is_range = true;
    range_rule.prefix_length = 96;
    check("a range rule refuses a family it cannot canonicalise",
          !rule_host_matches(&range_rule, AF_UNIX, NULL));
}

static void test_address_and_destination(void) {
    reset_behaviour();
    struct in6_addr v6loop;
    inet_pton(AF_INET6, "::1", &v6loop);
    check("IPv6 loopback is loopback", address_is_loopback(AF_INET6, &v6loop));
    struct in6_addr v6other;
    inet_pton(AF_INET6, "2001:db8::9", &v6other);
    check("an IPv6 non-loopback is not loopback", !address_is_loopback(AF_INET6, &v6other));
    struct in_addr v4;
    inet_pton(AF_INET, "10.0.0.1", &v4);
    check("an IPv4 non-loopback is not loopback", !address_is_loopback(AF_INET, &v4));
    check("an unknown family is not loopback", !address_is_loopback(AF_UNIX, &v4));

    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    struct sockaddr_in *v4in = (struct sockaddr_in *)&storage;
    v4in->sin_family = AF_INET;
    v4in->sin_port = htons(443);
    v4in->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    struct destination where = read_destination(&storage);
    check("an IPv4 destination reads its port back in host order",
          where.family == AF_INET && where.port == 443);
    check("an IPv4 destination points at its own address field",
          where.address == &v4in->sin_addr);
    memset(&storage, 0, sizeof(storage));
    struct sockaddr_in6 *v6in = (struct sockaddr_in6 *)&storage;
    v6in->sin6_family = AF_INET6;
    v6in->sin6_port = htons(8443);
    where = read_destination(&storage);
    check("an IPv6 destination reads its port back in host order",
          where.family == AF_INET6 && where.port == 8443);
    check("an IPv6 destination points at its own address field",
          where.address == &v6in->sin6_addr);
    storage.ss_family = AF_UNIX;
    where = read_destination(&storage);
    check("a non-INET destination carries no address", where.address == NULL);
}

/* format_endpoint writes each family as the guard's log line needs it, cuts short safely and
 * never writes past the size it was given. */
static void test_format_endpoint(void) {
    char text[ENDPOINT_TEXT_SIZE];
    struct in_addr v4;
    inet_pton(AF_INET, "203.0.113.7", &v4);
    struct destination where = { .family = AF_INET, .address = &v4, .port = 443 };
    size_t length = format_endpoint(&where, text, sizeof(text));
    check("an IPv4 endpoint is address colon port", strcmp(text, "203.0.113.7:443") == 0 && length == strlen(text));

    struct in6_addr v6;
    inet_pton(AF_INET6, "2001:db8::1", &v6);
    where = (struct destination){ .family = AF_INET6, .address = &v6, .port = 443 };
    format_endpoint(&where, text, sizeof(text));
    check("an IPv6 endpoint is bracketed", strcmp(text, "[2001:db8::1]:443") == 0);

    inet_pton(AF_INET6, "::ffff:203.0.113.7", &v6);
    format_endpoint(&where, text, sizeof(text));
    check("an IPv4-mapped endpoint keeps the IPv6 spelling in brackets", strcmp(text, "[::ffff:203.0.113.7]:443") == 0);

    inet_pton(AF_INET6, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", &v6);
    where.port = 65535;
    length = format_endpoint(&where, text, sizeof(text));
    check("the longest IPv6 endpoint fits ENDPOINT_TEXT_SIZE whole",
          strcmp(text, "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535") == 0 && length < sizeof(text));

    where = (struct destination){ .family = AF_UNIX, .address = nullptr, .port = 0 };
    format_endpoint(&where, text, sizeof(text));
    check("another family is named by its number", strcmp(text, "family 1") == 0);

    where = (struct destination){ .family = AF_INET, .address = nullptr, .port = 80 };
    format_endpoint(&where, text, sizeof(text));
    check("an IPv4 destination without an address is named by its family", strcmp(text, "family 2") == 0);

    char small[6];
    memset(small, 'x', sizeof(small));
    where = (struct destination){ .family = AF_INET, .address = &v4, .port = 443 };
    length = format_endpoint(&where, small, sizeof(small));
    check("a short buffer is cut short and terminated", strcmp(small, "203.0") == 0 && length == 5);

    char untouched = 'x';
    check("a zero size writes nothing and answers zero",
          format_endpoint(&where, &untouched, 0) == 0 && untouched == 'x');
}

static void test_exit_code_mapping(void) {
    int status = 0;
    check("a clean exit maps to its code", exit_code_from_status((7 << WAIT_STATUS_EXIT_CODE_SHIFT)) == 7);
    status = SIGKILL;
    check("a signal maps to 128 plus the signal", exit_code_from_status(status) == SIGNAL_EXIT_CODE_BASE + SIGKILL);
    check("an unusual status maps to the setup error", exit_code_from_status(WAIT_STATUS_STOPPED) == EXIT_CODE_SETUP_ERROR);
}

/* The disposition SIGCHLD has right now in this process. */
static void (*child_signal_handler(void))(int) {
    struct sigaction current;
    sigaction(SIGCHLD, NULL, &current);
    return current.sa_handler;
}

/* Sets SIGCHLD's disposition with sigaction, since signal() is faked in this suite. */
static void set_child_signal_handler(void (*handler)(int)) {
    struct sigaction wanted;
    memset(&wanted, 0, sizeof(wanted));
    wanted.sa_handler = handler;
    sigemptyset(&wanted.sa_mask);
    sigaction(SIGCHLD, &wanted, NULL);
}

static void test_child_signal_disposition(void) {
    struct sigaction inherited;
    set_child_signal_handler(SIG_IGN);
    take_default_child_signal(&inherited);
    check("an inherited ignored SIGCHLD is given its default in the supervisor, so its child is not "
          "reaped by the kernel",
          child_signal_handler() == SIG_DFL && inherited.sa_handler == SIG_IGN);
    restore_child_signal(&inherited);
    check("and the child gets the disposition its caller gave back before it becomes the command",
          child_signal_handler() == SIG_IGN);
    set_child_signal_handler(SIG_DFL);
}

/* Logs once quiet, which returns without writing, and once verbose, which writes and so
 * exercises the va_list block. */
static void test_verbose_logging(void) {
    reset_behaviour();
    set_verbose(false);
    log_verbose("quiet %d", 1);
    set_verbose(true);
    log_verbose("loud %d", 2);
    set_verbose(false);
    check("verbose logging runs both ways", true);
}

/* ------------------------------------------------- the notification service */

/* The socket inodes the wrapped readlink reports, each also recorded or looked up by its case. */
static constexpr uint64_t PERMITTED_STREAM_INODE = 5001;         /* an IPv4 stream socket a connect is made for */
static constexpr uint64_t PERMITTED_IPV6_STREAM_INODE = 5002;    /* an IPv6 stream socket a connect is made for */
static constexpr uint64_t CREATED_TCP_INODE = 8100;              /* the TCP socket the guard creates */
static constexpr uint64_t CREATED_UDP_INODE = 8200;              /* the UDP socket the guard creates */
static constexpr uint64_t CREATED_NONBLOCKING_UDP_INODE = 8201;  /* the non-blocking UDP socket the guard creates */
static constexpr uint64_t TRACKED_DATAGRAM_INODE = 8300;         /* a datagram socket already recorded */
static constexpr uint64_t UNNAMEABLE_STREAM_INODE = 8300;        /* a recorded stream socket /proc cannot name */
static constexpr uint64_t TRACKED_STREAM_INODE = 8400;           /* a stream socket already recorded */
static constexpr uint64_t HELD_BOUND_INODE = 9001;               /* a held socket bound to an explicit port */
static constexpr uint64_t HELD_UNBOUND_INODE = 9002;             /* a held socket never bound */
static constexpr uint64_t HELD_UNIX_INODE = 9003;                /* a held UNIX socket */
static constexpr uint64_t NEVER_HELD_INODE = 9004;               /* a socket the supervisor never created */
static constexpr uint64_t CREATED_UNIX_INODE = 9005;             /* the UNIX socket the guard creates */
static constexpr uint64_t CREATED_SEQPACKET_INODE = 9006;        /* the sequenced-packet socket the guard creates */
static constexpr uint64_t HELD_DATAGRAM_INODE = 9101;            /* a held datagram socket the supervisor sends on */
static constexpr int HELD_DESCRIPTOR = 700;                      /* a stand-in for the supervisor's own descriptor */
static constexpr int HELD_DATAGRAM_DESCRIPTOR = 710;             /* a stand-in for its descriptor for that datagram socket */
static constexpr uint16_t FAKE_SOURCE_PORT = 40000;              /* the port a held datagram socket is bound to */
static constexpr int FAKE_BACKLOG = 5;                           /* the backlog a listen asks for */
static constexpr uint16_t FAKE_BOUND_PORT = 8080;                /* the port a held socket is bound to */

static void service_once(void) {
    struct seccomp_notif request;
    struct seccomp_notif_resp response;
    memset(&request, 0, sizeof(request));
    memset(&response, 0, sizeof(response));
    service_one(FAKE_NOTIFY_DESCRIPTOR, &request, &response, sizeof(request));
}

static void test_service_paths(void) {
    reset_behaviour();
    bx->notif_recv_result = -1;
    service_once();
    check("a recv that fails is abandoned without answering", bx->answers == 0);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->notif_id_valid_result = -1;
    service_once();
    check("an invalid notification is not acted on", bx->answers == 0);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->process_vm_readv_result = -1;
    service_once();
    check("an unreadable address is refused with EACCES",
          bx->answers == 1 && bx->last_answer_error == -EACCES);

    reset_behaviour();
    bx->notif_recv_family = AF_UNIX;
    bx->process_vm_readv_result = 1;
    service_once();
    check("a UNIX-domain connect is refused", bx->answers == 1 && bx->last_answer_error == -EACCES);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->process_vm_readv_result = 1;
    remember_rule("127.0.0.2", "443", false);
    service_once();
    check("a destination the list forbids is refused",
          bx->answers == 1 && bx->last_answer_error == -EACCES && bx->connect_calls == 0);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->notif_recv_target_fd = 5;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = PERMITTED_STREAM_INODE;
    record_socket_type(PERMITTED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "443", false);
    service_once();
    check("a destination the list names by host and port is connected on the command's behalf",
          bx->connect_calls == 1 && bx->addfd_calls == 1 && bx->last_answer_error == 0);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->notif_recv_target_fd = 5;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = PERMITTED_STREAM_INODE;
    record_socket_type(PERMITTED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "443", false);
    service_once();
    check("a permitted connect is made and answered with success",
          bx->connect_calls == 1 && bx->addfd_calls == 1 && bx->answers == 1 &&
              bx->last_answer_error == 0);

    reset_behaviour();
    bx->notif_recv_family = AF_INET6;
    bx->notif_recv_port = 443;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = PERMITTED_IPV6_STREAM_INODE;
    record_socket_type(PERMITTED_IPV6_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("2001:db8::1", "443", false);
    service_once();
    check("a permitted IPv6 connect is made on the command's behalf",
          bx->connect_calls == 1 && bx->addfd_calls == 1 && bx->last_answer_error == 0);
}

/* The supervisor decides socket() and the send syscalls, not only connect. These drive the
 * socket kinds it refuses and allows, and a syscall it does not trap, through the dispatcher. The
 * datagram sends have their own cases, in test_datagram_mediation. */
static void test_egress_syscalls(void) {
    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_RAW;
    service_once();
    check("a raw socket is refused", bx->answers == 1 && bx->last_answer_error == -EACCES);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_DGRAM;
    bx->notif_socket_protocol = IPPROTO_ICMP;
    service_once();
    check("an ICMP datagram socket is refused", bx->answers == 1 && bx->last_answer_error == -EACCES);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_PACKET;
    bx->notif_socket_type = SOCK_RAW;
    service_once();
    check("a packet socket is refused", bx->answers == 1 && bx->last_answer_error == -EACCES);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK;
    bx->readlink_inode = CREATED_TCP_INODE;
    service_once();
    check("an ordinary TCP socket is created and handed to the child, its type recorded",
          bx->answers == 1 && bx->last_answer_error == 0 && bx->last_answer_val == FAKE_ADDFD_DESCRIPTOR &&
              lookup_socket_type(CREATED_TCP_INODE) == FD_TYPE_STREAM);

    reset_behaviour();
    set_verbose(true);
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_UNIX;
    bx->notif_socket_type = SOCK_DGRAM;
    bx->notif_send_result = -1;
    service_once();
    set_verbose(false);
    check("a continue whose notify send fails is tolerated", bx->answers == 1);

    reset_behaviour();
    bx->notif_recv_nr = __NR_getpid;
    service_once();
    check("a notification for a syscall the filter does not trap is refused closed",
          bx->answers == 1 && bx->last_answer_error == -EACCES);

    reset_behaviour();
    set_verbose(true);
    bx->notif_recv_nr = __NR_sendto;
    bx->notif_send_result = -1;
    service_once();
    set_verbose(false);
    check("an answer whose notify send fails is tolerated", bx->answers == 1);
}

/* The guard creates each INET socket itself and records its type, so a later connect can tell a
 * datagram socket (checked then let through) from a stream socket (injected, race-free). */
static void test_socket_tracking(void) {
    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_DGRAM;
    bx->readlink_inode = CREATED_UDP_INODE;
    service_once();
    check("a UDP socket is created and its type recorded",
          bx->answers == 1 && bx->last_answer_error == 0 && bx->last_answer_val == FAKE_ADDFD_DESCRIPTOR &&
              lookup_socket_type(CREATED_UDP_INODE) == FD_TYPE_DGRAM);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_STREAM;
    bx->socket_result = -1;
    service_once();
    check("a socket the guard cannot create is answered with the errno",
          bx->answers == 1 && bx->last_answer_error < 0);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_STREAM;
    bx->notif_addfd_result = FAKE_FAILS_TARGET_GONE;
    service_once();
    check("a socket whose ADDFD finds the child gone is dropped", bx->answers == 0);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_STREAM;
    bx->notif_addfd_result = -1;
    service_once();
    check("a socket whose ADDFD fails is answered with the errno",
          bx->answers == 1 && bx->last_answer_error < 0);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET6;
    bx->notif_socket_type = SOCK_DGRAM | SOCK_NONBLOCK;
    bx->fcntl_fails = 1;
    bx->readlink_inode = CREATED_NONBLOCKING_UDP_INODE;
    service_once();
    check("a non-blocking socket is still created when its flag cannot be read",
          bx->answers == 1 && bx->last_answer_val == FAKE_ADDFD_DESCRIPTOR &&
              lookup_socket_type(CREATED_NONBLOCKING_UDP_INODE) == FD_TYPE_DGRAM);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_UNIX;
    bx->notif_socket_type = SOCK_DGRAM;
    service_once();
    check("a socket that is neither a tracked INET socket nor able to listen is left to the kernel",
          bx->answers == 1 && bx->last_answer_flags == SECCOMP_USER_NOTIF_FLAG_CONTINUE &&
              held_sockets_count_for_tests() == 0);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_DATAGRAM_INODE;
    bx->getsockname_port = FAKE_SOURCE_PORT;
    record_socket_type(TRACKED_DATAGRAM_INODE, FD_TYPE_DGRAM);
    hold_socket(TRACKED_DATAGRAM_INODE, HELD_DATAGRAM_DESCRIPTOR);
    remember_rule("127.0.0.1", "53", true);
    service_once();
    check("a connect on a datagram socket is made by the supervisor on its own descriptor, not injected or continued",
          bx->answers == 1 && bx->last_answer_error == 0 && bx->connect_calls == 1 &&
              bx->last_connect_descriptor == HELD_DATAGRAM_DESCRIPTOR && bx->addfd_calls == 0 &&
              bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->notif_recv_target_fd = 9;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = 8301;
    remember_rule("127.0.0.1", "53", false);
    service_once();
    check("a connect on an untracked socket is refused, making no upstream connection",
          bx->answers == 1 && bx->connect_calls == 0 && bx->last_answer_error == -EACCES &&
              bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_kind = READLINK_PIPE;
    remember_rule("127.0.0.1", "53", false);
    service_once();
    check("a connect on a descriptor that is not a socket is refused, not injected over",
          bx->answers == 1 && bx->connect_calls == 0 && bx->last_answer_error == -EACCES &&
              bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_kind = READLINK_FAILS;
    bx->readlink_inode = UNNAMEABLE_STREAM_INODE;
    record_socket_type(UNNAMEABLE_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "53", false);
    service_once();
    check("a stream connect is refused when /proc cannot name the inode",
          bx->answers == 1 && bx->connect_calls == 0 && bx->last_answer_error == -EACCES &&
              bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "53", false);
    service_once();
    check("a connect on a tracked stream socket is injected, race-free",
          bx->answers == 1 && bx->connect_calls == 1 && bx->addfd_calls == 1);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "53", true);
    service_once();
    check("a stream connect is refused when only a udp rule names the destination",
          bx->answers == 1 && bx->connect_calls == 0 && bx->last_answer_error == -EACCES &&
              bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE);

    reset_behaviour();
    record_socket_type(0, FD_TYPE_STREAM);
    bool map_ok = lookup_socket_type(0) == FD_TYPE_UNKNOWN
                  && lookup_socket_type(9999) == FD_TYPE_UNKNOWN;
    record_socket_type(4242, FD_TYPE_STREAM);
    map_ok = map_ok && lookup_socket_type(4242) == FD_TYPE_STREAM;
    record_socket_type(4242, FD_TYPE_DGRAM);
    map_ok = map_ok && lookup_socket_type(4242) == FD_TYPE_DGRAM;
    check("inode zero is ignored, an absent inode is unknown, and reuse overwrites", map_ok);

    reset_behaviour();
    for (unsigned long long inode = 1; inode <= SOCKET_TYPE_TABLE_SIZE; inode++) {
        record_socket_type(inode, FD_TYPE_STREAM);
    }
    record_socket_type(SOCKET_TYPE_TABLE_SIZE + 1, FD_TYPE_DGRAM);
    check("a full table still records by evicting a slot, and an absent inode reads unknown",
          lookup_socket_type(SOCKET_TYPE_TABLE_SIZE + 1) == FD_TYPE_DGRAM
              && lookup_socket_type(SOCKET_TYPE_TABLE_SIZE + 2) == FD_TYPE_UNKNOWN);
}

/* Points the next notification at a listen() on a socket with this inode. */
static void arrange_listen(uint64_t inode) {
    bx->notif_recv_nr = __NR_listen;
    bx->notif_recv_target_fd = 6;
    bx->notif_listen_backlog = FAKE_BACKLOG;
    bx->readlink_inode = inode;
}

static bool answered_not_continued(void) {
    return bx->answers == 1 && bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE;
}

/* Every sockets the supervisor creates for a listen, and every way a listen() is answered. */
static void test_listen_closure(void) {
    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_UNIX;
    bx->notif_socket_type = SOCK_STREAM;
    bx->readlink_inode = CREATED_UNIX_INODE;
    service_once();
    check("a UNIX stream socket is created by the guard, held, and not tracked as INET",
          bx->answers == 1 && bx->last_answer_val == FAKE_ADDFD_DESCRIPTOR &&
              held_socket_descriptor(CREATED_UNIX_INODE) == FAKE_OUTWARD_SOCKET_DESCRIPTOR &&
              lookup_socket_type(CREATED_UNIX_INODE) == FD_TYPE_UNKNOWN);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_STREAM;
    bx->readlink_inode = CREATED_TCP_INODE;
    service_once();
    check("an INET stream socket is both tracked and held",
          bx->answers == 1 && lookup_socket_type(CREATED_TCP_INODE) == FD_TYPE_STREAM &&
              held_socket_descriptor(CREATED_TCP_INODE) == FAKE_OUTWARD_SOCKET_DESCRIPTOR);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET6;
    bx->notif_socket_type = SOCK_SEQPACKET;
    bx->readlink_inode = CREATED_SEQPACKET_INODE;
    service_once();
    check("a sequenced-packet socket is held but not tracked, it can listen and never connects here",
          bx->answers == 1 && held_socket_descriptor(CREATED_SEQPACKET_INODE) == FAKE_OUTWARD_SOCKET_DESCRIPTOR &&
              lookup_socket_type(CREATED_SEQPACKET_INODE) == FD_TYPE_UNKNOWN);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_DGRAM;
    bx->readlink_inode = CREATED_UDP_INODE;
    service_once();
    check("a datagram socket is tracked and held, because every datagram it sends is sent by the supervisor",
          bx->answers == 1 && lookup_socket_type(CREATED_UDP_INODE) == FD_TYPE_DGRAM &&
              held_socket_descriptor(CREATED_UDP_INODE) == FAKE_OUTWARD_SOCKET_DESCRIPTOR);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_STREAM;
    bx->notif_addfd_result = -1;
    service_once();
    check("a stream socket whose injection fails is not held", held_sockets_count_for_tests() == 0);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_STREAM;
    bx->readlink_kind = READLINK_FAILS;
    service_once();
    check("a stream socket /proc cannot name is created but cannot be held, so it can never listen",
          bx->answers == 1 && bx->last_answer_error == 0 && held_sockets_count_for_tests() == 0);

    reset_behaviour();
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_BOUND_INODE);
    bx->getsockname_port = FAKE_BOUND_PORT;
    service_once();
    check("a held socket bound to an explicit port is made to listen by the supervisor, not continued",
          answered_not_continued() && bx->last_answer_error == 0 && bx->last_answer_val == 0 &&
              bx->listen_calls == 1 && bx->last_listen_descriptor == HELD_DESCRIPTOR &&
              bx->last_listen_backlog == FAKE_BACKLOG);
    check("the supervisor lets go of a socket once it listens, so its port is free when the command closes",
          held_socket_descriptor(HELD_BOUND_INODE) < 0 && was_listened(HELD_BOUND_INODE));
    bx->answers = 0;
    bx->listen_calls = 0;
    service_once();
    check("a repeated listen is answered 0 without calling the kernel again",
          answered_not_continued() && bx->last_answer_error == 0 && bx->listen_calls == 0);

    reset_behaviour();
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_BOUND_INODE);
    bx->getsockname_family = AF_INET6;
    bx->getsockname_port = FAKE_BOUND_PORT;
    service_once();
    check("an IPv6 socket bound to an explicit port may listen",
          answered_not_continued() && bx->last_answer_error == 0 && bx->listen_calls == 1);

    reset_behaviour();
    hold_socket(HELD_UNBOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_UNBOUND_INODE);
    service_once();
    check("a held socket that was never bound is refused, the kernel would pick it a port",
          answered_not_continued() && bx->last_answer_error == -EACCES && bx->listen_calls == 0 &&
              held_socket_descriptor(HELD_UNBOUND_INODE) == HELD_DESCRIPTOR);

    reset_behaviour();
    hold_socket(HELD_UNBOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_UNBOUND_INODE);
    bx->getsockname_family = AF_INET6;
    service_once();
    check("an unbound IPv6 socket is refused the same way",
          answered_not_continued() && bx->last_answer_error == -EACCES && bx->listen_calls == 0);

    reset_behaviour();
    configure_ephemeral_listen(true);
    hold_socket(HELD_UNBOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_UNBOUND_INODE);
    service_once();
    check("a socket that was never bound may listen where the policy grants an ephemeral bind",
          answered_not_continued() && bx->last_answer_error == 0 && bx->listen_calls == 1);

    reset_behaviour();
    hold_socket(HELD_UNIX_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_UNIX_INODE);
    bx->getsockname_family = AF_UNIX;
    service_once();
    check("a UNIX socket may listen, Landlock judged where it was bound",
          answered_not_continued() && bx->last_answer_error == 0 && bx->listen_calls == 1);

    reset_behaviour();
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_BOUND_INODE);
    bx->getsockname_family = AF_PACKET;
    service_once();
    check("a held socket of any other family is refused",
          answered_not_continued() && bx->last_answer_error == -EACCES && bx->listen_calls == 0);

    reset_behaviour();
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_BOUND_INODE);
    bx->getsockname_result = -1;
    service_once();
    check("a held socket whose address cannot be read is refused",
          answered_not_continued() && bx->last_answer_error == -EACCES && bx->listen_calls == 0);

    reset_behaviour();
    arrange_listen(NEVER_HELD_INODE);
    bx->getsockname_port = FAKE_BOUND_PORT;
    service_once();
    check("a listen on a socket the supervisor never created is refused, not continued",
          answered_not_continued() && bx->last_answer_error == -EACCES && bx->listen_calls == 0);

    reset_behaviour();
    arrange_listen(NEVER_HELD_INODE);
    bx->readlink_kind = READLINK_FAILS;
    service_once();
    check("a listen on a descriptor /proc cannot name is refused, not continued",
          answered_not_continued() && bx->last_answer_error == -EACCES && bx->listen_calls == 0);

    reset_behaviour();
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_BOUND_INODE);
    bx->getsockname_port = FAKE_BOUND_PORT;
    bx->listen_result = -1;
    bx->listen_errno = EADDRINUSE;
    service_once();
    check("a listen the kernel refuses is answered with its errno and the socket stays held",
          answered_not_continued() && bx->last_answer_error == -EADDRINUSE &&
              held_socket_descriptor(HELD_BOUND_INODE) == HELD_DESCRIPTOR && !was_listened(HELD_BOUND_INODE));

    reset_behaviour();
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_BOUND_INODE);
    bx->getsockname_port = FAKE_BOUND_PORT;
    bx->notif_id_valid_result = -1;
    service_once();
    check("a listen whose notification is no longer valid is dropped before the supervisor listens",
          bx->answers == 0 && bx->listen_calls == 0 && held_socket_descriptor(HELD_BOUND_INODE) == HELD_DESCRIPTOR);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    hold_socket(TRACKED_STREAM_INODE, HELD_DESCRIPTOR);
    remember_rule("127.0.0.1", "53", false);
    service_once();
    check("a connect that injects the socket lets go of the socket it replaced",
          bx->answers == 1 && bx->connect_calls == 1 && held_socket_descriptor(TRACKED_STREAM_INODE) < 0);

    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    bx->connect_result = -1;
    bx->connect_errno = ECONNREFUSED;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    hold_socket(TRACKED_STREAM_INODE, HELD_DESCRIPTOR);
    remember_rule("127.0.0.1", "53", false);
    service_once();
    check("a connect that fails keeps the socket held, so the command can still listen on it",
          bx->answers == 1 && held_socket_descriptor(TRACKED_STREAM_INODE) == HELD_DESCRIPTOR);

    reset_behaviour();
    constexpr int FIRST_TABLE_DESCRIPTOR = 1000;
    constexpr int NEW_TABLE_DESCRIPTOR = 2000;
    for (size_t inode = 1; inode <= HELD_SOCKET_CAPACITY; inode++) {
        hold_socket(inode, FIRST_TABLE_DESCRIPTOR + (int)inode);
    }
    check("the held table takes its capacity", held_sockets_count_for_tests() == HELD_SOCKET_CAPACITY);
    hold_socket(HELD_SOCKET_CAPACITY + 1, NEW_TABLE_DESCRIPTOR);
    check("a full table evicts the oldest socket and keeps the others and the newest",
          held_sockets_count_for_tests() == HELD_SOCKET_CAPACITY && held_socket_descriptor(1) < 0 &&
              held_socket_descriptor(2) == FIRST_TABLE_DESCRIPTOR + 2 &&
              held_socket_descriptor(HELD_SOCKET_CAPACITY + 1) == NEW_TABLE_DESCRIPTOR);
    hold_socket(HELD_SOCKET_CAPACITY + 2, NEW_TABLE_DESCRIPTOR + 1);
    check("the next eviction takes the next oldest, wherever its slot is",
          held_socket_descriptor(2) < 0 && held_socket_descriptor(3) == FIRST_TABLE_DESCRIPTOR + 3 &&
              held_sockets_count_for_tests() == HELD_SOCKET_CAPACITY);

    reset_behaviour();
    for (size_t inode = 1; inode <= HELD_SOCKET_CAPACITY; inode++) {
        hold_socket(inode, FIRST_TABLE_DESCRIPTOR + (int)inode);
    }
    check("using a held socket answers its descriptor",
          use_held_socket(1) == FIRST_TABLE_DESCRIPTOR + 1);
    hold_socket(HELD_SOCKET_CAPACITY + 1, NEW_TABLE_DESCRIPTOR);
    check("a socket in use is the last to be evicted, the least recently used goes instead",
          held_socket_descriptor(1) == FIRST_TABLE_DESCRIPTOR + 1 && held_socket_descriptor(2) < 0 &&
              held_socket_descriptor(3) == FIRST_TABLE_DESCRIPTOR + 3);

    reset_behaviour();
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR + 1);
    check("holding an inode again replaces its entry",
          held_sockets_count_for_tests() == 1 && held_socket_descriptor(HELD_BOUND_INODE) == HELD_DESCRIPTOR + 1);
    hold_socket(0, HELD_DESCRIPTOR + 2);
    release_held_socket(0);
    release_held_socket(NEVER_HELD_INODE);
    check("inode zero is never held, and releasing one that is not held changes nothing",
          held_sockets_count_for_tests() == 1 && held_socket_descriptor(0) < 0);
    release_held_socket(HELD_BOUND_INODE);
    check("releasing a held socket empties its slot", held_sockets_count_for_tests() == 0);

    reset_behaviour();
    remember_listened(0);
    check("inode zero is never remembered as listened", !was_listened(0));
    remember_listened(HELD_BOUND_INODE);
    check("a socket that listened is remembered", was_listened(HELD_BOUND_INODE));
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    check("a new socket with a recycled inode starts un-listened", !was_listened(HELD_BOUND_INODE));
    constexpr uint64_t FIRST_LISTENED_INODE = 100000;
    for (size_t index = 0; index <= LISTENED_SOCKET_CAPACITY; index++) {
        remember_listened(FIRST_LISTENED_INODE + index);
    }
    check("the listened set is a ring that forgets its oldest entry first",
          !was_listened(FIRST_LISTENED_INODE) && was_listened(FIRST_LISTENED_INODE + 1) &&
              was_listened(FIRST_LISTENED_INODE + LISTENED_SOCKET_CAPACITY));
}

/* A datagram socket the supervisor created and holds, bound to a source port, and the next
 * notification pointed at a send, from the command's descriptor 6, on the socket that inode names. */
static void arrange_held_datagram(int syscall_number) {
    bx->notif_recv_nr = syscall_number;
    bx->notif_recv_target_fd = 6;
    bx->readlink_inode = HELD_DATAGRAM_INODE;
    bx->getsockname_family = AF_INET;
    bx->getsockname_port = FAKE_SOURCE_PORT;
    bx->process_vm_readv_result = 1;
    record_socket_type(HELD_DATAGRAM_INODE, FD_TYPE_DGRAM);
    hold_socket(HELD_DATAGRAM_INODE, HELD_DATAGRAM_DESCRIPTOR);
}

/* The same, sending to 127.0.0.1 on this port, which a UDP rule names. */
static void arrange_datagram_send(int syscall_number, uint16_t port) {
    arrange_held_datagram(syscall_number);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = port;
    bx->msg_mode = syscall_number == __NR_sendmsg;
    bx->mmsg_mode = syscall_number == __NR_sendmmsg;
    remember_rule("127.0.0.1", "53", true);
}

/* Whether the answer was an error of this kind and the supervisor sent nothing. */
static bool refused_with(int error) {
    return bx->answers == 1 && bx->last_answer_error == -error && bx->sendto_calls == 0 &&
           bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE;
}

/* Whether the supervisor sent exactly this many datagrams, answered with this value, and never
 * continued the call in the command. */
static bool sent_and_answered(int datagrams, int64_t value) {
    return bx->answers == 1 && bx->last_answer_error == 0 && bx->last_answer_val == value &&
           bx->sendto_calls == datagrams && bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE;
}

static void test_datagram_sendto(void) {
    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    service_once();
    check("a sendto to a listed destination is sent by the supervisor from its own copy, to that port",
          sent_and_answered(1, FAKE_DATAGRAM_LENGTH) && bx->last_sendto_length == FAKE_DATAGRAM_LENGTH &&
              bx->last_sendto_port == 53 && bx->last_sendto_name_length == sizeof(struct sockaddr_in) &&
              (bx->last_sendto_flags & MSG_NOSIGNAL) && (bx->last_sendto_flags & MSG_DONTWAIT));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_recv_family = AF_INET6;
    remember_rule("2001:db8::1", "53", true);
    service_once();
    check("a sendto to a listed IPv6 destination is sent too, to that port",
          sent_and_answered(1, FAKE_DATAGRAM_LENGTH) && bx->last_sendto_port == 53 &&
              bx->last_sendto_name_length == sizeof(struct sockaddr_in6));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_length = 0;
    service_once();
    check("an empty datagram is sent, and nothing is read from the command for it",
          sent_and_answered(1, 0) && bx->last_sendto_length == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 9999);
    service_once();
    check("a sendto to a destination the list does not name is refused and nothing is sent",
          refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_recv_family = AF_UNIX;
    service_once();
    check("a sendto to a UNIX address is refused, where it used to be let through", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_send_flags = MSG_FASTOPEN;
    service_once();
    check("a send with TCP Fast Open is refused even to a listed destination", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_send_flags = MSG_OOB;
    service_once();
    check("a send with a flag the supervisor cannot pass on is refused with EOPNOTSUPP",
          refused_with(EOPNOTSUPP));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_send_flags = MSG_MORE | MSG_CONFIRM | MSG_DONTROUTE;
    service_once();
    check("the flags the supervisor can pass on go to its own send",
          sent_and_answered(1, FAKE_DATAGRAM_LENGTH) &&
              (bx->last_sendto_flags & (MSG_MORE | MSG_CONFIRM | MSG_DONTROUTE)) ==
                  (MSG_MORE | MSG_CONFIRM | MSG_DONTROUTE));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_recv_family = 0;
    service_once();
    check("a sendto with no destination is a send on the connected socket, with no name",
          sent_and_answered(1, FAKE_DATAGRAM_LENGTH) && bx->last_sendto_name_length == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_address_length = sizeof(struct sockaddr_storage) + 1;
    service_once();
    check("an address longer than any socket address is refused with EINVAL", refused_with(EINVAL));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->process_vm_readv_result = 0;
    service_once();
    check("a sendto whose address cannot be read is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->data_unreadable = 1;
    service_once();
    check("a sendto whose data cannot be read is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_length = 65536;
    service_once();
    check("a datagram beyond 64 KiB is refused with EMSGSIZE", refused_with(EMSGSIZE));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_length = 65535;
    service_once();
    check("a datagram of exactly 64 KiB less one is sent",
          sent_and_answered(1, 65535) && bx->last_sendto_length == 65535);
}

static void test_datagram_provenance(void) {
    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    release_held_socket(HELD_DATAGRAM_INODE);
    service_once();
    check("a send on a datagram socket the supervisor no longer holds is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    record_socket_type(HELD_DATAGRAM_INODE, FD_TYPE_STREAM);
    service_once();
    check("a sendto with a destination on a stream socket is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->readlink_kind = READLINK_PIPE;
    service_once();
    check("a send on a descriptor that is not a socket is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->getsockname_port = 0;
    service_once();
    check("a send on a socket bound to no port is refused when the policy grants no ephemeral bind",
          refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->getsockname_port = 0;
    configure_ephemeral_udp_bind(true);
    service_once();
    check("a send on a socket bound to no port goes ahead when the policy grants an ephemeral bind",
          sent_and_answered(1, FAKE_DATAGRAM_LENGTH));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->getsockname_family = AF_INET6;
    bx->getsockname_port = FAKE_SOURCE_PORT;
    service_once();
    check("a socket bound to an IPv6 port may send", sent_and_answered(1, FAKE_DATAGRAM_LENGTH));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->getsockname_family = AF_UNIX;
    service_once();
    check("a socket of another family than IPv4 and IPv6 is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->getsockname_result = -1;
    service_once();
    check("a socket whose address the kernel cannot report is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_recv_family = 0;
    bx->getsockname_port = 0;
    service_once();
    check("a send with no destination on a socket bound to no port is refused too, the kernel would bind it first",
          refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_recv_family = 0;
    configure_ephemeral_udp_bind(true);
    bx->getsockname_port = 0;
    service_once();
    check("a send with no destination on an unbound socket goes ahead when the policy grants an ephemeral bind",
          sent_and_answered(1, FAKE_DATAGRAM_LENGTH));

    reset_behaviour();
    check("a socket nobody holds has no descriptor to use",
          use_held_socket(HELD_DATAGRAM_INODE) == -1 && use_held_socket(0) == -1);
}

static void test_datagram_kernel_answers(void) {
    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_result = -1;
    bx->sendto_errno = ECONNREFUSED;
    service_once();
    check("an error the kernel gives the supervisor's send is the command's answer",
          bx->answers == 1 && bx->last_answer_error == -ECONNREFUSED && bx->sendto_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_result = 7;
    service_once();
    check("a send the kernel took in part is answered with the count it took",
          sent_and_answered(1, 7));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_eintr_once = 1;
    service_once();
    check("a send the kernel interrupts is repeated", sent_and_answered(2, FAKE_DATAGRAM_LENGTH));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_eagain_first = 1;
    bx->poll_result = 1;
    bx->poll_revents = POLLOUT;
    service_once();
    check("a blocking socket that cannot take the datagram is waited on once, then the send is made",
          sent_and_answered(2, FAKE_DATAGRAM_LENGTH) && bx->poll_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_eagain_first = 2;
    bx->poll_result = 1;
    bx->poll_revents = POLLOUT;
    service_once();
    check("a socket still full after the wait is answered EAGAIN, with one wait and no second one",
          bx->answers == 1 && bx->last_answer_error == -EAGAIN && bx->sendto_calls == 2 &&
              bx->poll_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_eagain_first = 1;
    bx->poll_result = 0;
    service_once();
    check("a socket that stays full for the whole wait is answered EAGAIN",
          bx->answers == 1 && bx->last_answer_error == -EAGAIN && bx->sendto_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_eagain_first = 1;
    bx->fcntl_getfl_value = O_NONBLOCK;
    service_once();
    check("a non-blocking socket that cannot take the datagram is answered EAGAIN with no wait",
          bx->answers == 1 && bx->last_answer_error == -EAGAIN && bx->sendto_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_eagain_first = 1;
    bx->notif_send_flags = MSG_DONTWAIT;
    service_once();
    check("a send the command asked not to block is answered EAGAIN with no wait",
          bx->answers == 1 && bx->last_answer_error == -EAGAIN && bx->sendto_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_eagain_first = 1;
    bx->fcntl_fails = 1;
    service_once();
    check("a socket whose mode cannot be read is never waited on",
          bx->answers == 1 && bx->last_answer_error == -EAGAIN && bx->sendto_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_eagain_first = 1;
    bx->poll_eintr_once = 1;
    bx->poll_result = 0;
    service_once();
    check("a wait that is interrupted is answered EAGAIN too, so the supervisor never stalls",
          bx->answers == 1 && bx->last_answer_error == -EAGAIN);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->id_valid_fail_at = 1;
    service_once();
    check("a sendto whose notification turns invalid after the address read is dropped, nothing sent",
          bx->answers == 0 && bx->sendto_calls == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->id_valid_fail_at = 2;
    service_once();
    check("a sendto whose notification turns invalid after the data read is dropped, nothing sent",
          bx->answers == 0 && bx->sendto_calls == 0);
}

static void test_datagram_sendmsg(void) {
    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->iov_count = 3;
    service_once();
    check("a sendmsg to a listed destination is sent as one datagram of every segment",
          sent_and_answered(1, 3 * FAKE_DATAGRAM_LENGTH) &&
              bx->last_sendto_length == 3 * FAKE_DATAGRAM_LENGTH && bx->last_sendto_port == 53);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 9999);
    service_once();
    check("a sendmsg to a destination the list does not name is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->msg_name_missing = 1;
    service_once();
    check("a sendmsg with no destination is a send on the connected socket, with no name",
          sent_and_answered(1, FAKE_DATAGRAM_LENGTH) && bx->last_sendto_name_length == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->iov_count = 0;
    service_once();
    check("a sendmsg of no segments sends an empty datagram", sent_and_answered(1, 0));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->message_control = 1;
    service_once();
    check("a sendmsg with ancillary data is refused, it can steer a datagram", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->message_iovlen = 1025;
    service_once();
    check("a sendmsg of more segments than the kernel takes is refused with EMSGSIZE",
          refused_with(EMSGSIZE));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->iov_count = 2;
    bx->segment_length = 40000;
    service_once();
    check("a sendmsg whose segments together exceed 64 KiB is refused with EMSGSIZE",
          refused_with(EMSGSIZE));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->iov_unreadable = 1;
    service_once();
    check("a sendmsg whose segment list cannot be read is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->iov_unreadable = 1;
    bx->id_valid_fail_at = 2;
    service_once();
    check("a sendmsg whose notification turns invalid before the segment list is read is dropped",
          bx->answers == 0 && bx->sendto_calls == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->notif_send_flags = MSG_FASTOPEN;
    service_once();
    check("a sendmsg with TCP Fast Open is refused even to a listed destination", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->process_vm_readv_result = 0;
    service_once();
    check("a sendmsg whose header cannot be read is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->id_valid_fail_at = 1;
    service_once();
    check("a sendmsg whose notification turns invalid after the header read is dropped",
          bx->answers == 0 && bx->sendto_calls == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    release_held_socket(HELD_DATAGRAM_INODE);
    service_once();
    check("a sendmsg on a socket the supervisor does not hold is refused, not continued",
          refused_with(EACCES));
}

static void test_datagram_sendmmsg(void) {
    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->mmsg_count = 3;
    service_once();
    check("a sendmmsg batch to a listed destination is sent message by message, and the count answered",
          sent_and_answered(3, 3) && bx->writev_calls == 3 &&
              bx->written_lengths[0] == FAKE_DATAGRAM_LENGTH &&
              bx->written_lengths[2] == FAKE_DATAGRAM_LENGTH);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->mmsg_count = 2000;
    bx->mmsg_name_missing = 1;
    service_once();
        check("a sendmmsg count beyond the kernel's limit is cut down to it", sent_and_answered(1024, 1024));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->mmsg_count = 3;
    bx->writev_fail_at = 1;
    service_once();
    check("a first length that cannot be written back is the batch's error, EFAULT, as in the kernel",
          bx->answers == 1 && bx->last_answer_error == -EFAULT && bx->sendto_calls == 1 &&
              bx->writev_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->mmsg_count = 3;
    bx->writev_fail_at = 2;
    service_once();
    check("a later length that cannot be written back ends the batch, and that message is not counted",
          bx->answers == 1 && bx->last_answer_error == 0 && bx->last_answer_val == 1 &&
              bx->sendto_calls == 2 && bx->writev_calls == 2);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->mmsg_count = 2;
    bx->writev_short = 1;
    service_once();
    check("a length written in part counts as not written",
          bx->answers == 1 && bx->last_answer_error == -EFAULT && bx->sendto_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->mmsg_count = 9;
    service_once();
    check("only the first eight written lengths are recorded by the test, all nine are written",
          sent_and_answered(9, 9) && bx->writev_calls == 9);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->mmsg_hetero = 1;
    bx->mmsg_count = 2;
    service_once();
    check("a later message to a destination the list does not name ends the batch, the count stands",
          bx->answers == 1 && bx->last_answer_error == 0 && bx->last_answer_val == 1 &&
              bx->sendto_calls == 1);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 9999);
    service_once();
    check("a first message to a destination the list does not name is the batch's error",
          refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->mmsg_vlen_zero = 1;
    service_once();
    check("a batch of no messages sends nothing and answers zero",
          bx->answers == 1 && bx->last_answer_error == 0 && bx->last_answer_val == 0 &&
              bx->sendto_calls == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->process_vm_readv_result = 0;
    service_once();
    check("a sendmmsg whose entry cannot be read is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->id_valid_fail_at = 1;
    service_once();
    check("a sendmmsg whose notification turns invalid after an entry read is dropped",
          bx->answers == 0 && bx->sendto_calls == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->id_valid_fail_at = 2;
    service_once();
    check("a sendmmsg whose notification turns invalid while its message is judged is dropped",
          bx->answers == 0 && bx->sendto_calls == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->message_control = 1;
    service_once();
    check("a sendmmsg message with ancillary data is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    bx->notif_send_flags = MSG_FASTOPEN;
    service_once();
    check("a sendmmsg with TCP Fast Open is refused", refused_with(EACCES));

    reset_behaviour();
    arrange_datagram_send(__NR_sendmmsg, 53);
    release_held_socket(HELD_DATAGRAM_INODE);
    service_once();
    check("a sendmmsg on a socket the supervisor does not hold is refused", refused_with(EACCES));
}

static void test_datagram_connect(void) {
    reset_behaviour();
    arrange_held_datagram(__NR_connect);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    remember_rule("127.0.0.1", "53", true);
    service_once();
    check("a datagram connect to a listed destination is made on the supervisor's own descriptor",
          bx->answers == 1 && bx->last_answer_error == 0 && bx->connect_calls == 1 &&
              bx->last_connect_descriptor == HELD_DATAGRAM_DESCRIPTOR && bx->last_connect_port == 53 &&
              bx->addfd_calls == 0 && bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE);

    reset_behaviour();
    arrange_held_datagram(__NR_connect);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 9999;
    remember_rule("127.0.0.1", "53", true);
    service_once();
    check("a datagram connect to a destination the list does not name is refused",
          bx->answers == 1 && bx->last_answer_error == -EACCES && bx->connect_calls == 0);

    reset_behaviour();
    arrange_held_datagram(__NR_connect);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->connect_result = -1;
    bx->connect_errno = ENETUNREACH;
    remember_rule("127.0.0.1", "53", true);
    service_once();
    check("an error the kernel gives the supervisor's connect is the command's answer",
          bx->answers == 1 && bx->last_answer_error == -ENETUNREACH && bx->connect_calls == 1);

    reset_behaviour();
    arrange_held_datagram(__NR_connect);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    remember_rule("127.0.0.1", "53", true);
    release_held_socket(HELD_DATAGRAM_INODE);
    service_once();
    check("a datagram connect on a socket the supervisor does not hold is refused, not continued",
          bx->answers == 1 && bx->last_answer_error == -EACCES && bx->connect_calls == 0 &&
              bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE);

    reset_behaviour();
    arrange_held_datagram(__NR_connect);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->getsockname_port = 0;
    remember_rule("127.0.0.1", "53", true);
    service_once();
    check("a datagram connect on a socket bound to no port is refused without an ephemeral bind grant",
          bx->answers == 1 && bx->last_answer_error == -EACCES && bx->connect_calls == 0);

    reset_behaviour();
    arrange_held_datagram(__NR_connect);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->getsockname_port = 0;
    configure_ephemeral_udp_bind(true);
    remember_rule("127.0.0.1", "53", true);
    service_once();
    check("a datagram connect on a socket bound to no port goes ahead with an ephemeral bind grant",
          bx->answers == 1 && bx->last_answer_error == 0 && bx->connect_calls == 1);
}

/* The output the last resolve case wrote, and the status it ended with. */
static char dns_output[8192];

static int run_resolve(const char *resolver, char *const *names) {
    bx->dns_active = 1;
    FILE *out = tmpfile();
    if (out == NULL) {
        perror("tmpfile");
        exit(HARNESS_SETUP_FAILURE);
    }
    int status = run_resolve_mode(resolver, names, out);
    rewind(out);
    size_t length = fread(dns_output, 1, sizeof(dns_output) - 1, out);
    dns_output[length] = '\0';
    fclose(out);
    bx->dns_active = 0;
    return status;
}

static size_t count_lines(const char *text) {
    size_t lines = 0;
    for (; *text != '\0'; text++) {
        if (*text == '\n') {
            lines++;
        }
    }
    return lines;
}

/* A resolve case that must end with the setup status and write nothing. */
static bool resolve_refused(const char *name) {
    char *names[] = { (char *)name, NULL };
    int status = run_resolve("192.0.2.53", names);
    return status == EXIT_CODE_SETUP_ERROR && dns_output[0] == '\0';
}

static void test_resolver_endpoints(void) {
    struct sockaddr_storage address;
    socklen_t length = 0;
    check("a resolver address alone takes port 53",
          parse_resolver_endpoint("192.0.2.53", &address, &length) && address.ss_family == AF_INET &&
              ntohs(((struct sockaddr_in *)&address)->sin_port) == 53 && length == sizeof(struct sockaddr_in));
    check("a resolver address with a port keeps it",
          parse_resolver_endpoint("192.0.2.53:5353", &address, &length) &&
              ntohs(((struct sockaddr_in *)&address)->sin_port) == 5353);
    check("a bracketed IPv6 resolver with a port is read",
          parse_resolver_endpoint("[2001:db8::53]:5353", &address, &length) && address.ss_family == AF_INET6 &&
              ntohs(((struct sockaddr_in6 *)&address)->sin6_port) == 5353 && length == sizeof(struct sockaddr_in6));
    check("a bracketed IPv6 resolver with no port takes port 53",
          parse_resolver_endpoint("[2001:db8::53]", &address, &length) &&
              ntohs(((struct sockaddr_in6 *)&address)->sin6_port) == 53);
    const char *refused[] = {
        "", "example.com", "2001:db8::53", "[2001:db8::53", "[]:53", "[2001:db8::53]x", "192.0.2.53:0",
        "192.0.2.53:abc", "192.0.2.53:", "192.0.2.53:70000", "[2001:db8::53]:", "[2001:db8::53]:0", "[not-an-ip]:53",
        "[192.0.2.53]:53", ":53", "999.0.0.1", "[2001:db8:2001:db8:2001:db8:2001:db8:2001:db8:2001:db8]:53",
        "1111111111111111111111111111111111111111111111111111:53"
    };
    bool all_refused = true;
    for (size_t index = 0; index < sizeof(refused) / sizeof(refused[0]); index++) {
        if (parse_resolver_endpoint(refused[index], &address, &length)) {
            printf("      accepted: %s\n", refused[index]);
            all_refused = false;
        }
    }
    check("a resolver that is empty, a name, a bare IPv6 address, unclosed, portless or out of range is refused",
          all_refused);
}

static void test_resolve_mode(void) {
    test_resolver_endpoints();
    char *one[] = { "example.test", NULL };

    reset_behaviour();
    check("a name with two IPv4 addresses and one IPv6 address is written, one line each",
          run_resolve("192.0.2.53:5353", one) == 0 &&
              strcmp(dns_output, "example.test 192.0.2.1\nexample.test 192.0.2.2\nexample.test 2001:db8::1\n") == 0);
    check("the resolver is connected to at its port, and asked twice, once for each record type",
          bx->last_connect_port == 5353 && bx->last_connect_family == AF_INET && bx->dns_queries == 2);
    const unsigned char *query = bx->dns_query;
    check("the query carries a random id, asks for recursion, one question and one EDNS0 record",
          query[0] == 0xBE && query[1] == 0xEF && query[2] == 0x01 && query[5] == 1 && query[11] == 1);
    check("the question is the name as labels, the type, the Internet class, then the EDNS0 record",
          memcmp(query + 12, "\x07" "example\x04" "test", 13) == 0 && query[25] == 0 && query[26] == 0 &&
              query[27] == 28 && query[28] == 0 && query[29] == 1 && query[31] == 0 && query[32] == 41 &&
              bx->dns_query_length == 12 + 18 + 11);

    reset_behaviour();
    check("a bracketed IPv6 resolver is connected to over IPv6",
          run_resolve("[2001:db8::53]:5353", one) == 0 && bx->last_connect_family == AF_INET6 &&
              bx->last_connect_port == 5353);
    reset_behaviour();
    check("a resolver with no port is asked on port 53",
          run_resolve("192.0.2.53", one) == 0 && bx->last_connect_port == 53);

    reset_behaviour();
    bx->dns_behaviour[1] = DNS_NO_RECORDS;
    check("an empty AAAA answer is not a failure when A gave addresses",
          run_resolve("192.0.2.53", one) == 0 && count_lines(dns_output) == 2);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_NO_RECORDS;
    check("an empty A answer is not a failure when AAAA gave an address",
          run_resolve("192.0.2.53", one) == 0 && strcmp(dns_output, "example.test 2001:db8::1\n") == 0);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_NXDOMAIN;
    check("a name error for one record type is not a failure when the other type gave an address",
          run_resolve("192.0.2.53", one) == 0 && count_lines(dns_output) == 1);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_NO_RECORDS;
    bx->dns_behaviour[1] = DNS_NO_RECORDS;
    check("a name with no address of either type is refused, and nothing is written", resolve_refused("example.test"));
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_NXDOMAIN;
    bx->dns_behaviour[1] = DNS_NXDOMAIN;
    check("a name that does not exist is refused", resolve_refused("example.test"));

    reset_behaviour();
    bx->dns_behaviour[0] = DNS_SERVFAIL;
    check("a resolver failure on the A query is refused", resolve_refused("example.test"));
    reset_behaviour();
    bx->dns_behaviour[1] = DNS_SERVFAIL;
    check("a resolver failure on the AAAA query is refused, however good the A answer was",
          resolve_refused("example.test"));
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_TRUNCATED;
    check("a truncated answer is refused rather than used in part", resolve_refused("example.test"));

    struct {
        int behaviour;
        const char *what;
    } unanswered[] = {
        { DNS_SILENT, "a resolver that never answers" },
        { DNS_WRONG_ID, "an answer with another query's id" },
        { DNS_WRONG_QUESTION, "an answer to another question" },
        { DNS_NOT_A_RESPONSE, "a packet that is not marked as a response" },
        { DNS_NONSTANDARD_OPCODE, "a response with an opcode that is not a query" },
        { DNS_TWO_QUESTIONS, "a response that claims two questions" },
    };
    for (size_t index = 0; index < sizeof(unanswered) / sizeof(unanswered[0]); index++) {
        reset_behaviour();
        bx->dns_behaviour[0] = unanswered[index].behaviour;
        char label[160];
        snprintf(label, sizeof(label), "%s is refused as timed out, after both tries", unanswered[index].what);
        check(label, resolve_refused("example.test") && bx->dns_queries == 2);
    }

    reset_behaviour();
    bx->dns_strays = 4;
    check("four packets that are not the answer are set aside and the answer after them is taken",
          run_resolve("192.0.2.53", one) == 0 && bx->dns_queries == 2);
    reset_behaviour();
    bx->dns_strays = 5;
    check("five packets that are not the answer count as no answer, in both tries",
          resolve_refused("example.test") && bx->dns_queries == 2);
    reset_behaviour();
    bx->recv_fails = 1;
    check("a receive that fails is no answer either", resolve_refused("example.test"));

    reset_behaviour();
    set_verbose(true);
    bx->dns_behaviour[0] = DNS_MANY;
    check("twenty addresses are cut to sixteen, the rest dropped",
          run_resolve("192.0.2.53", one) == 0 && count_lines(dns_output) == 16);
    reset_behaviour();
    bx->dns_behaviour[1] = DNS_MANY;
    check("sixteen is the limit for the name as a whole, IPv4 and IPv6 together",
          run_resolve("192.0.2.53", one) == 0 && count_lines(dns_output) == 16);
    set_verbose(false);

    reset_behaviour();
    bx->dns_behaviour[0] = DNS_ALIAS;
    bx->dns_behaviour[1] = DNS_ALIAS;
    check("an alias record is stepped over and the address after it is kept",
          run_resolve("192.0.2.53", one) == 0 && strcmp(dns_output, "example.test 192.0.2.1\nexample.test 2001:db8::1\n") == 0);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_FOREIGN_OWNER;
    check("an address record that belongs to another name is not an address of the name asked",
          run_resolve("192.0.2.53", one) == 0 && strcmp(dns_output, "example.test 2001:db8::1\n") == 0);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_FOREIGN_OWNER;
    bx->dns_behaviour[1] = DNS_FOREIGN_OWNER;
    check("an answer holding only records of another name leaves no address, and the run is refused",
          resolve_refused("example.test"));
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_ALIAS_CHAIN;
    bx->dns_behaviour[1] = DNS_ALIAS_CHAIN;
    check("a chain of aliases is followed to its address, whatever order the resolver wrote it in",
          run_resolve("192.0.2.53", one) == 0 && strcmp(dns_output, "example.test 192.0.2.1\nexample.test 2001:db8::1\n") == 0);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_ALIAS_LOOP;
    bx->dns_behaviour[1] = DNS_ALIAS_LOOP;
    check("aliases that lead to each other end the lookup with no address", resolve_refused("example.test") && bx->dns_queries == 2);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_ALIAS_DEEP;
    bx->dns_behaviour[1] = DNS_ALIAS_DEEP;
    check("a chain of aliases longer than eight is not followed to its end, so its address is not taken",
          resolve_refused("example.test"));
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_OWNER_WITH_DOT;
    check("a record whose one label holds a dot is refused, not read as the name it spells",
          resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_OWNER_WITH_ZERO;
    check("a record whose label holds a zero byte is refused, not read as a shorter name",
          resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_ALIAS_TARGET_CUT;
    check("an alias whose target runs past its data is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_TOO_MANY_RECORDS;
    check("an answer with more records than the limit is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_poke_offset = 0;
    bx->dns_poke_value = 0xc0;
    bx->dns_poke_second = 30;
    check("a record name that points at itself is refused, not followed for ever",
          resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_poke_offset = 0;
    bx->dns_poke_value = 0xc0;
    bx->dns_poke_second = 0xff;
    check("a record name that points past the end of the message is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_poke_offset = 0;
    bx->dns_poke_value = 63;
    bx->dns_poke_second = 'x';
    check("a record name whose label runs past the end of the message is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_poke_offset = 0;
    bx->dns_poke_value = 0;
    bx->dns_poke_second = 0;
    check("a record whose name is the root is not a record of the name asked", resolve_refused("example.test"));

    reset_behaviour();
    bx->dns_behaviour[0] = DNS_FOREIGN_CLASS;
    bx->dns_behaviour[1] = DNS_NO_RECORDS;
    check("a record of another class than the Internet one is not an address",
          run_resolve("192.0.2.53", one) == 0 && strcmp(dns_output, "example.test 192.0.2.2\n") == 0);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_OTHER_TYPE;
    bx->dns_behaviour[1] = DNS_OTHER_TYPE;
    check("a record of another type in the answer is not an address of the asked type",
          run_resolve("192.0.2.53", one) == 0 && strcmp(dns_output, "example.test 192.0.2.1\nexample.test 2001:db8::1\n") == 0);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_LABEL_OWNER;
    bx->dns_behaviour[1] = DNS_LABEL_OWNER;
    check("records named by labels, not a pointer, are read too", run_resolve("192.0.2.53", one) == 0 && count_lines(dns_output) == 3);

    reset_behaviour();
    bx->dns_cut_to = 20;
    check("a reply too short to hold the question is no answer, in both tries",
          resolve_refused("example.test") && bx->dns_queries == 2);

    reset_behaviour();
    bx->dns_count_override = 5;
    check("an answer that claims more records than it holds is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_cut_to = 30 + 1;
    check("an answer cut inside a record's name is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_cut_to = 30 + 2;
    check("an answer cut before a record's fixed part is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_cut_to = 30 + 12 + 2;
    check("an answer cut inside a record's data is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_poke_offset = 0;
    bx->dns_poke_value = 0x40;
    check("a record name with a label type nobody uses is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_poke_offset = 11;
    bx->dns_poke_value = 3;
    check("an IPv4 record that is not four bytes long is refused", resolve_refused("example.test") && bx->dns_queries == 1);
    reset_behaviour();
    bx->dns_behaviour[0] = DNS_NO_RECORDS;
    bx->dns_poke_offset = 11;
    bx->dns_poke_value = 15;
    check("an IPv6 record that is not sixteen bytes long is refused", resolve_refused("example.test") && bx->dns_queries == 2);

    reset_behaviour();
    bx->socket_result = -1;
    check("a resolver socket that cannot be made is refused", resolve_refused("example.test"));
    reset_behaviour();
    bx->connect_result = -1;
    bx->connect_errno = ENETUNREACH;
    check("a resolver that cannot be connected to is refused", resolve_refused("example.test"));
    reset_behaviour();
    bx->send_fails = 1;
    check("a query that cannot be sent is refused", resolve_refused("example.test"));
    reset_behaviour();
    bx->getrandom_fails = 1;
    check("no random id is no query", resolve_refused("example.test"));

    const char *invalid[] = { "", "a..b", "bad!name.test", "-", ".", "x.", };
    bool invalid_all = true;
    for (size_t index = 0; index < 3; index++) {
        reset_behaviour();
        if (!resolve_refused(invalid[index])) {
            printf("      sent: %s\n", invalid[index]);
            invalid_all = false;
        }
    }
    check("an empty name, an empty label and a character no label may hold are never put in a query",
          invalid_all);
    char long_label[80];
    memset(long_label, 'a', 64);
    long_label[64] = '\0';
    reset_behaviour();
    check("a label of 64 characters is refused", resolve_refused(long_label));
    char long_name[300];
    memset(long_name, 'a', sizeof(long_name));
    for (size_t at = 50; at < sizeof(long_name); at += 50) {
        long_name[at] = '.';
    }
    long_name[sizeof(long_name) - 1] = '\0';
    reset_behaviour();
    check("a name beyond 253 characters is refused", resolve_refused(long_name));
    char *dotted[] = { "example.test.", NULL };
    reset_behaviour();
    check("a name with a trailing dot is sent as the same question", run_resolve("192.0.2.53", dotted) == 0 &&
              memcmp(bx->dns_query + 12, "\x07" "example\x04" "test", 13) == 0 && bx->dns_query[25] == 0);
    char *underscored[] = { "_sip._udp.example-1.test", NULL };
    reset_behaviour();
    check("a service name with underscores and a hyphen in a label is sent",
          run_resolve("192.0.2.53", underscored) == 0);

    reset_behaviour();
    char *two[] = { "first.test", "second.test", NULL };
    check("several names are resolved in one call, each line naming its name",
          run_resolve("192.0.2.53", two) == 0 && count_lines(dns_output) == 6 &&
              strstr(dns_output, "second.test 192.0.2.2") != NULL && bx->dns_queries == 4);
    reset_behaviour();
    bx->dns_behaviour[1] = DNS_SERVFAIL;
    check("when a later name fails, nothing is written, the earlier names included",
          !(run_resolve("192.0.2.53", two) == 0) && dns_output[0] == '\0');

    reset_behaviour();
    char *many_names[RESOLVE_NAMES_MAXIMUM + 2];
    for (size_t index = 0; index < RESOLVE_NAMES_MAXIMUM + 1; index++) {
        many_names[index] = "example.test";
    }
    many_names[RESOLVE_NAMES_MAXIMUM + 1] = NULL;
    check("more names than the limit are refused before any is asked",
          run_resolve("192.0.2.53", many_names) == EXIT_CODE_SETUP_ERROR && bx->dns_queries == 0);
    char *exactly_limit[RESOLVE_NAMES_MAXIMUM + 1];
    for (size_t index = 0; index < RESOLVE_NAMES_MAXIMUM; index++) {
        exactly_limit[index] = "example.test";
    }
    exactly_limit[RESOLVE_NAMES_MAXIMUM] = NULL;
    reset_behaviour();
    check("exactly the limit of names is resolved", run_resolve("192.0.2.53", exactly_limit) == 0);

    reset_behaviour();
    check("a resolver that cannot be read is refused before any query",
          run_resolve("example.com", one) == EXIT_CODE_SETUP_ERROR && bx->dns_queries == 0);
    reset_behaviour();
    check("no resolver at all is refused", run_resolve(NULL, one) == EXIT_CODE_SETUP_ERROR);

    struct guard_options parsed;
    char *resolving[] = { "guard", "--resolve", "--resolver", "192.0.2.53:5353", "--", "example.test", NULL };
    parse_arguments(6, resolving, &parsed);
    check("--resolve with --resolver keeps the names after -- as the arguments",
          parsed.resolve && strcmp(parsed.resolver_endpoint, "192.0.2.53:5353") == 0 &&
              strcmp(parsed.command[0], "example.test") == 0);
    char *dangling_resolver[] = { "guard", "--resolver", NULL };
    check("a --resolver with no value is a usage error", run_main(dangling_resolver) == EXIT_CODE_USAGE);
    reset_behaviour();
    bx->dns_active = 1;
    check("the program in resolve mode ends with the status of the lookup",
          run_main(resolving) == 0);
    bx->dns_active = 0;
    char *plain_parse[] = { "guard", "--", "cmd", NULL };
    parse_arguments(3, plain_parse, &parsed);
    check("a normal call is not in resolve mode", !parsed.resolve && parsed.resolver_endpoint == NULL);
}

/* Writes a standard query for a name, given as DNS labels, into out and answers its length. */
static size_t make_lookup(unsigned char *out, const char *labels, size_t labels_length, unsigned char type,
                          unsigned char klass) {
    static const unsigned char header[] = { 0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
    memcpy(out, header, sizeof(header));
    size_t at = sizeof(header);
    memcpy(out + at, labels, labels_length);
    at += labels_length;
    const unsigned char tail[] = { 0, 0, type, 0, klass };
    memcpy(out + at, tail, sizeof(tail));
    return at + sizeof(tail);
}

/* The names every responder case is started with. */
static char *responder_names[] = { "example.com", "Host.Example.Org", NULL };

/* The reply the last lookup got, and the response code it carries. */
static unsigned char lookup_reply[NAME_REPLY_MAXIMUM];

/* Looks a name up and answers the length of the reply. */
static size_t look_name_up(const char *labels, size_t labels_length, unsigned char type, unsigned char klass) {
    unsigned char query[600];
    size_t length = make_lookup(query, labels, labels_length, type, klass);
    return answer_name_query(query, length, responder_names, lookup_reply);
}
#define LOOK_UP(labels, type, klass) look_name_up(labels, sizeof(labels) - 1, type, klass)

/* Whether the last reply holds one address, the placeholder's. */
static bool replied_placeholder(size_t length) {
    static const unsigned char placeholder[] = { 127, 0, 0, 2 };
    return length > 4 && (lookup_reply[3] & 0x0f) == 0 && lookup_reply[7] == 1
           && memcmp(lookup_reply + length - 4, placeholder, 4) == 0;
}

/* Whether the last reply says the name does not exist, with no record. */
static bool replied_unknown(size_t length) {
    return length > 0 && (lookup_reply[3] & 0x0f) == 3 && lookup_reply[7] == 0;
}

static void test_name_answers(void) {
    check("a lookup of a subdomain, at any depth and in any case, gets the placeholder",
          replied_placeholder(LOOK_UP("\3api\7example\3com", 1, 1))
              && replied_placeholder(LOOK_UP("\1a\1b\7EXAMPLE\3Com", 1, 1))
              && replied_placeholder(LOOK_UP("\3api\4host\7example\3org", 1, 1)));
    check("and the reply repeats the id, keeps recursion desired and is marked a response",
          lookup_reply[0] == 0x12 && lookup_reply[1] == 0x34 && lookup_reply[2] == 0x81 && lookup_reply[5] == 1);
    check("a lookup of the name itself gets the placeholder too",
          replied_placeholder(LOOK_UP("\7example\3com", 1, 1)));
    check("a name that only ends in the same letters, holds the name inside, or lies above it does not exist",
          replied_unknown(LOOK_UP("\12notexample\3com", 1, 1))
              && replied_unknown(LOOK_UP("\7example\3com\4evil\3org", 1, 1))
              && replied_unknown(LOOK_UP("\3com", 1, 1)) && replied_unknown(LOOK_UP("", 1, 1)));
    check("a dot inside a label is not a label boundary",
          replied_unknown(LOOK_UP("\13example.com", 1, 1)) && replied_unknown(LOOK_UP("\13api.example\3com", 1, 1)));
    size_t length = LOOK_UP("\3api\7example\3com", 28, 1);
    check("another record type of a covered name gets an empty answer, not a missing name",
          length > 0 && (lookup_reply[3] & 0x0f) == 0 && lookup_reply[7] == 0);
    check("a class other than the Internet's is not covered",
          replied_unknown(LOOK_UP("\3api\7example\3com", 1, 3)));

    unsigned char query[600];
    size_t whole = make_lookup(query, "\3api\7example\3com", 16, 1, 1);
    bool any_cut_answered = false;
    for (size_t cut = 0; cut < whole; cut++) {
        any_cut_answered |= answer_name_query(query, cut, responder_names, lookup_reply) != 0;
    }
    check("a query cut short anywhere gets no reply", !any_cut_answered);
    query[2] = 0x81;
    bool response_answered = answer_name_query(query, whole, responder_names, lookup_reply) != 0;
    query[2] = 0x29;
    bool opcode_answered = answer_name_query(query, whole, responder_names, lookup_reply) != 0;
    query[2] = 0x01;
    query[5] = 2;
    bool two_answered = answer_name_query(query, whole, responder_names, lookup_reply) != 0;
    check("a response, another opcode and two questions get no reply",
          !response_answered && !opcode_answered && !two_answered);
    check("a compression pointer in the question gets no reply", LOOK_UP("\300\14", 1, 1) == 0);
    char longest[256];
    for (size_t at = 0; at < sizeof(longest); at++) {
        longest[at] = at % 64 == 0 ? 63 : 'a';
    }
    check("a name longer than a name may be gets no reply", look_name_up(longest, sizeof(longest), 1, 1) == 0);
}

/* Runs the answer mode until the arranged receive error ends it, and keeps what it wrote. */
static int run_responder(void) {
    FILE *out = tmpfile();
    if (out == NULL) {
        perror("tmpfile");
        exit(HARNESS_SETUP_FAILURE);
    }
    int status = run_answer_mode(responder_names, out);
    rewind(out);
    size_t length = fread(dns_output, 1, sizeof(dns_output) - 1, out);
    dns_output[length] = '\0';
    fclose(out);
    return status;
}

static void test_answer_mode(void) {
    reset_behaviour();
    bx->lookup_length = make_lookup(bx->lookup, "\3api\7example\3com", 16, 1, 1);
    int status = run_responder();
    char expected[64];
    snprintf(expected, sizeof(expected), "127.0.0.1:%d\n", FAKE_KERNEL_PORT);
    check("the answer mode writes where it listens, on a port the kernel picked",
          strcmp(dns_output, expected) == 0 && bx->bind_calls == 1);
    check("it answers the query, and ends with the setup status only when it can no longer receive",
          status == EXIT_CODE_SETUP_ERROR && bx->recvfrom_calls == 3 && bx->sendto_calls == 1
              && bx->last_reply[7] == 1);

    reset_behaviour();
    bx->lookup_length = 4;
    (void)run_responder();
    check("a packet that is no query is not answered", bx->sendto_calls == 0);

    reset_behaviour();
    bx->lookup_length = make_lookup(bx->lookup, "\3api\7example\3com", 16, 1, 1);
    bx->sendto_result = -1;
    bx->sendto_errno = EAGAIN;
    set_verbose(true);
    (void)run_responder();
    check("an answer that cannot be sent does not end the mode", bx->recvfrom_calls == 3);

    reset_behaviour();
    bx->socket_result = -1;
    bool no_socket = run_responder() == EXIT_CODE_SETUP_ERROR && dns_output[0] == '\0';
    reset_behaviour();
    bx->bind_result = -1;
    bool no_bind = run_responder() == EXIT_CODE_SETUP_ERROR && dns_output[0] == '\0';
    reset_behaviour();
    bx->getsockname_result = -1;
    bool no_name = run_responder() == EXIT_CODE_SETUP_ERROR && dns_output[0] == '\0';
    check("a responder that cannot listen says so and writes no address", no_socket && no_bind && no_name);

    reset_behaviour();
    char *answering[] = { "guard", "--answer-names", "--", "example.com", NULL };
    check("the program in answer mode ends with the mode's status", run_main(answering) == EXIT_CODE_SETUP_ERROR);
}

/* Arranges a datagram connect to 127.0.0.1:port, on a socket with no source port and no rule for it,
 * in a run whose nameservers are 127.0.0.1 and an IPv6 one. */
static void arrange_lookup_connect(uint16_t port) {
    reset_behaviour();
    arrange_held_datagram(__NR_connect);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = port;
    bx->getsockname_port = 0;
    (void)configure_name_responder("127.0.0.1:5353");
    (void)add_redirected_nameserver("2001:db8::53");
    (void)add_redirected_nameserver("127.0.0.1");
}

static void test_lookup_redirection(void) {
    arrange_lookup_connect(53);
    service_once();
    check("a lookup no rule grants goes to the responder, with no source port granted",
          bx->last_answer_error == 0 && bx->connect_calls == 1 && bx->last_connect_port == 5353
              && bx->last_connect_descriptor == HELD_DATAGRAM_DESCRIPTOR);

    arrange_lookup_connect(54);
    service_once();
    check("another port of the nameserver is refused", bx->last_answer_error == -EACCES && bx->connect_calls == 0);

    arrange_lookup_connect(53);
    name_responder_reset_for_tests();
    (void)configure_name_responder("127.0.0.1:5353");
    (void)add_redirected_nameserver("127.0.0.53");
    service_once();
    check("port 53 of an address that is no nameserver of the run is refused",
          bx->last_answer_error == -EACCES && bx->connect_calls == 0);

    arrange_lookup_connect(53);
    configure_ephemeral_udp_bind(true);
    remember_rule("127.0.0.1", "53", true);
    service_once();
    check("a udp rule that grants the nameserver wins, and the nameserver itself is asked",
          bx->last_answer_error == 0 && bx->last_connect_port == 53);

    arrange_lookup_connect(53);
    release_held_socket(HELD_DATAGRAM_INODE);
    service_once();
    check("a lookup on a socket the supervisor does not hold is refused",
          bx->last_answer_error == -EACCES && bx->connect_calls == 0);

    arrange_lookup_connect(53);
    bx->connect_result = -1;
    bx->connect_errno = EAFNOSUPPORT;
    service_once();
    check("an error of the connect to the responder is the command's answer", bx->last_answer_error == -EAFNOSUPPORT);

    arrange_lookup_connect(53);
    bx->notif_recv_nr = __NR_sendto;
    service_once();
    check("a send that names the nameserver without a connect is refused",
          bx->last_answer_error == -EACCES && bx->sendto_calls == 0);

    reset_behaviour();
    struct in6_addr v6;
    inet_pton(AF_INET6, "2001:db8::53", &v6);
    struct destination where = { .family = AF_INET6, .port = 53, .address = &v6 };
    (void)add_redirected_nameserver("2001:db8::53");
    bool without_responder = is_redirected_lookup(&where);
    (void)configure_name_responder("127.0.0.1:5353");
    check("an IPv6 nameserver is redirected too, and none without a responder",
          !without_responder && is_redirected_lookup(&where));
    name_responder_reset_for_tests();
    check("a responder that is no IPv4 address and port is not taken",
          !configure_name_responder("[::1]:5353") && !configure_name_responder("example.com:53"));
    bool all_taken = add_redirected_nameserver("fe80::1%eth0");
    for (size_t index = 0; index < NAMESERVERS_MAXIMUM; index++) {
        all_taken &= add_redirected_nameserver("192.0.2.53");
    }
    check("a nameserver with a zone is left out, and the table takes no more than it holds",
          all_taken && !add_redirected_nameserver("192.0.2.54"));
}

static void test_responder_options(void) {
    struct guard_options parsed;
    char *redirecting[] = { "guard", "--name-responder", "127.0.0.1:5353", "--nameserver", "192.0.2.53",
                            "--nameserver", "192.0.2.54", "--", "cmd", NULL };
    parse_arguments(9, redirecting, &parsed);
    check("--name-responder and every --nameserver are read",
          strcmp(parsed.name_responder, "127.0.0.1:5353") == 0 && parsed.nameserver_count == 2
              && strcmp(parsed.nameservers[1], "192.0.2.54") == 0 && !parsed.answer_names);
    char *dangling_responder[] = { "guard", "--name-responder", NULL };
    char *dangling_nameserver[] = { "guard", "--nameserver", NULL };
    check("either with no value is a usage error",
          run_main(dangling_responder) == EXIT_CODE_USAGE && run_main(dangling_nameserver) == EXIT_CODE_USAGE);
    char *unusable[] = { "guard", "--name-responder", "nonsense", "--", "cmd", NULL };
    reset_behaviour();
    check("a responder the guard cannot read refuses the run", run_main(unusable) == EXIT_CODE_SETUP_ERROR);
    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    check("a run with a responder is supervised like any other", run_main(redirecting) == 0);
}

/* The datagram sends and connects are made by the supervisor and never continued in the command,
 * so a second thread cannot change the destination after it was judged. */
static void test_datagram_mediation(void) {
    test_datagram_sendto();
    test_datagram_provenance();
    test_datagram_kernel_answers();
    test_datagram_sendmsg();
    test_datagram_sendmmsg();
    test_datagram_connect();
}

/* Makes one allowed connection for a descriptor whose fdinfo file holds the text, or cannot be
 * opened when the text is null, with the outward socket reported as blocking. */
static void connect_over_descriptor(const char *fdinfo_text) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    struct seccomp_notif_resp response;
    reset_behaviour();
    bx->fdinfo_text = fdinfo_text;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
}

/* The injected socket keeps the two modes of the descriptor it replaces, each on its own, and
 * takes neither from any other flag or from an fdinfo file that cannot be read. */
static void test_connect_keeps_the_modes(void) {
    char text[96];
    connect_over_descriptor("pos:\t0\nflags:\t02\nmnt_id:\t9\n");
    check("a blocking descriptor kept across exec stays both",
          bx->addfd_calls == 1 && bx->addfd_newfd_flags == 0 && !(bx->fcntl_setfl_value & O_NONBLOCK));
    check("the modes are read from the descriptor the command named",
          strcmp(bx->fdinfo_path, "/proc/12345/fdinfo/5") == 0);

    snprintf(text, sizeof(text), "pos:\t0\nflags:\t0%o\n", (unsigned int)(O_RDWR | O_NONBLOCK));
    connect_over_descriptor(text);
    check("a non-blocking descriptor stays non-blocking",
          bx->addfd_calls == 1 && bx->addfd_newfd_flags == 0 && (bx->fcntl_setfl_value & O_NONBLOCK));

    snprintf(text, sizeof(text), "pos:\t0\nflags:\t0%o\n", (unsigned int)(O_RDWR | O_CLOEXEC));
    connect_over_descriptor(text);
    check("a descriptor closed on exec stays closed on exec",
          bx->addfd_newfd_flags == O_CLOEXEC && !(bx->fcntl_setfl_value & O_NONBLOCK));

    snprintf(text, sizeof(text), "flags:\t0%o\n", (unsigned int)(O_RDWR | O_APPEND | O_NONBLOCK | O_CLOEXEC));
    connect_over_descriptor(text);
    check("both modes are kept together, and no other flag is",
          bx->addfd_newfd_flags == O_CLOEXEC && bx->fcntl_setfl_value == O_NONBLOCK);

    connect_over_descriptor("pos:\t0\n");
    check("a file that names no flags leaves an ordinary socket",
          bx->addfd_calls == 1 && bx->last_answer_error == 0 && bx->addfd_newfd_flags == 0);
    connect_over_descriptor(NULL);
    check("and so does one that cannot be opened",
          bx->addfd_calls == 1 && bx->last_answer_error == 0 && bx->addfd_newfd_flags == 0);
}

/* Every way a connect made on the command's behalf can end. A poll result of 0 is a
 * timeout, and one of -1 is a poll error that is not EINTR. FAKE_FAILS_TARGET_GONE
 * stands for ENOENT: on addfd the command is gone, not our failure, and on send it is
 * ignored. Any other send error is logged under verbose. */
static void test_connect_on_behalf_paths(void) {
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    struct seccomp_notif_resp response;

    reset_behaviour();
    bx->socket_result = -1;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("a socket that cannot be made is reported", bx->last_answer_error == -EMFILE);

    reset_behaviour();
    bx->connect_result = -1;
    bx->connect_errno = ECONNREFUSED;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("a refused connection is reported as its errno", bx->last_answer_error == -ECONNREFUSED);

    reset_behaviour();
    bx->connect_result = -1;
    bx->connect_errno = EINPROGRESS;
    bx->poll_result = 1;
    bx->poll_revents = POLLOUT;
    bx->getsockopt_so_error = 0;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("a connection that completes after polling is injected",
          bx->addfd_calls == 1 && bx->last_answer_error == 0);

    reset_behaviour();
    bx->connect_result = -1;
    bx->connect_errno = EINPROGRESS;
    bx->poll_result = 0;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("a connection that times out is reported", bx->last_answer_error == -ETIMEDOUT);

    reset_behaviour();
    bx->connect_result = -1;
    bx->connect_errno = EINPROGRESS;
    bx->poll_result = -1;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("a poll error while connecting is reported", bx->last_answer_error == -ECONNREFUSED);

    reset_behaviour();
    bx->connect_result = -1;
    bx->connect_errno = EINPROGRESS;
    bx->poll_result = 1;
    bx->poll_revents = POLLOUT;
    bx->getsockopt_so_error = ECONNREFUSED;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("a socket error found after polling is reported", bx->last_answer_error == -ECONNREFUSED);

    reset_behaviour();
    bx->connect_result = -1;
    bx->connect_errno = EINPROGRESS;
    bx->poll_eintr_once = 1;
    bx->poll_result = 1;
    bx->poll_revents = POLLOUT;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("poll retries on EINTR", bx->addfd_calls == 1);

    reset_behaviour();
    bx->connect_result = -1;
    bx->connect_errno = EINPROGRESS;
    bx->poll_result = 1;
    bx->poll_revents = POLLOUT;
    bx->getsockopt_result = -1;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("a getsockopt failure is reported", bx->last_answer_error == -EINVAL);

    reset_behaviour();
    bx->notif_addfd_result = -1;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("an addfd failure is reported", bx->last_answer_error == -EINVAL);

    reset_behaviour();
    bx->notif_addfd_result = FAKE_FAILS_TARGET_GONE;
    connect_on_behalf(FAKE_NOTIFY_DESCRIPTOR, &response, 1, FAKE_COMMAND_PID, FAKE_TARGET_DESCRIPTOR, AF_INET, (struct sockaddr *)&address, sizeof(address));
    check("an addfd on a vanished command is not answered", bx->answers == 0);

    reset_behaviour();
    bx->notif_send_result = FAKE_FAILS_TARGET_GONE;
    answer(FAKE_NOTIFY_DESCRIPTOR, &response, 1, 0, -EACCES);
    check("a send to a vanished command is not an error", bx->answers == 1);

    reset_behaviour();
    set_verbose(true);
    bx->notif_send_result = -1;
    answer(FAKE_NOTIFY_DESCRIPTOR, &response, 1, 0, -EACCES);
    set_verbose(false);
    check("a send error is logged", bx->answers == 1);

    reset_behaviour();
    bx->notif_send_eintr = 2;
    answer(FAKE_NOTIFY_DESCRIPTOR, &response, 1, 0, -EACCES);
    check("an answer a signal interrupts is sent again until it is delivered",
          bx->answers == 3 && bx->notif_send_eintr == 0 && bx->last_answer_error == -EACCES
              && bx->last_answer_flags == 0);

    reset_behaviour();
    memset(&response, 0, sizeof(response));
    response.error = -EACCES;
    bx->notif_send_eintr = 1;
    bool refusal_sent = send_notification_response(FAKE_NOTIFY_DESCRIPTOR, &response);
    check("the shared send sends a refusal exactly as given, never adding the continue flag",
          refusal_sent && bx->answers == 2 && bx->last_answer_flags == 0
              && bx->last_answer_error == -EACCES && response.flags == 0);
    reset_behaviour();
    response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    response.error = 0;
    bool continue_sent = send_notification_response(FAKE_NOTIFY_DESCRIPTOR, &response);
    check("and a continue exactly as given",
          continue_sent && bx->last_answer_flags == SECCOMP_USER_NOTIF_FLAG_CONTINUE);
}

static void test_read_peer_address_edges(void) {
    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    struct sockaddr_storage out;
    check("a length too short to carry a family is refused",
          read_peer_address(1, FAKE_ADDRESS_POINTER, 1, &out) == 0);
    bx->process_vm_readv_result = 1;
    check("a claimed length beyond the storage is clamped and read",
          read_peer_address(1, FAKE_ADDRESS_POINTER, 4096, &out) > 0);
}

static void test_receive_descriptor(void) {
    reset_behaviour();
    check("a valid descriptor message yields the descriptor", receive_descriptor(FAKE_HANDOFF_SOCKET_DESCRIPTOR) == FAKE_RECEIVED_DESCRIPTOR);
    reset_behaviour();
    bx->recvmsg_result = 0;
    check("an end of file on the socket is refused", receive_descriptor(FAKE_HANDOFF_SOCKET_DESCRIPTOR) == -1);
    reset_behaviour();
    bx->recvmsg_bad_cmsg = 1;
    check("a message with no control data is refused", receive_descriptor(FAKE_HANDOFF_SOCKET_DESCRIPTOR) == -1);
    reset_behaviour();
    bx->recvmsg_wrong = RECVMSG_WRONG_LEVEL;
    check("a message with the wrong control level is refused", receive_descriptor(FAKE_HANDOFF_SOCKET_DESCRIPTOR) == -1);
    reset_behaviour();
    bx->recvmsg_wrong = RECVMSG_WRONG_TYPE;
    check("a message with the wrong control type is refused", receive_descriptor(FAKE_HANDOFF_SOCKET_DESCRIPTOR) == -1);
    reset_behaviour();
    bx->recvmsg_wrong = RECVMSG_WRONG_LENGTH;
    check("a message of the wrong control length is refused", receive_descriptor(FAKE_HANDOFF_SOCKET_DESCRIPTOR) == -1);
}

/* The supervise loop. A failing size query falls back to the compiled sizes, and the
 * case with small sizes has the kernel report sizes smaller than this build's structs. */
static void test_supervise_loop(void) {
    reset_behaviour();
    bx->notif_sizes_result = -1;
    bx->supervise_services = 1;
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->process_vm_readv_result = 1;
    supervise(FAKE_NOTIFY_DESCRIPTOR);
    check("the supervise loop services a notification then ends on hangup", bx->answers == 1);

    reset_behaviour();
    bx->supervise_poll_error = 1;
    supervise(FAKE_NOTIFY_DESCRIPTOR);
    check("the supervise loop ends on a poll error without servicing anything", bx->answers == 0);

    reset_behaviour();
    bx->supervise_poll_eintr_once = 1;
    supervise(FAKE_NOTIFY_DESCRIPTOR);
    check("the supervise loop retries on EINTR then ends on hangup", bx->answers == 0);

    reset_behaviour();
    bx->notif_sizes_small = 1;
    bx->supervise_services = 1;
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->process_vm_readv_result = 1;
    supervise(FAKE_NOTIFY_DESCRIPTOR);
    check("undersized reported notif sizes are clamped up so a notification is still serviced",
          bx->answers == 1);

    reset_behaviour();
    bx->calloc_fails = 1;
    supervise(FAKE_NOTIFY_DESCRIPTOR);
    bx->calloc_fails = 0;
    check("a supervisor that cannot allocate its buffers gives up cleanly", bx->answers == 0);
}

/* ---------------------------------------------------------- the exit paths */

static void test_argument_errors(void) {
    char *none[] = { "guard", NULL };
    check("no command is a usage error", run_main(none) == EXIT_CODE_USAGE);
    char *only_dashes[] = { "guard", "--", NULL };
    check("nothing after -- is a usage error", run_main(only_dashes) == EXIT_CODE_USAGE);
    char *bad_option[] = { "guard", "--nonsense", "--", "cmd", NULL };
    check("an unknown option is a usage error", run_main(bad_option) == EXIT_CODE_USAGE);
    char *dangling_rules[] = { "guard", "--rules", NULL };
    check("a --rules with no value is a usage error", run_main(dangling_rules) == EXIT_CODE_USAGE);
    char *unreadable[] = { "guard", "--rules", "/dev/null/impossible", "--", "cmd", NULL };
    check("an unreadable rules file refuses the run", run_main(unreadable) == EXIT_CODE_SETUP_ERROR);
    struct guard_options parsed;
    char *ephemeral[] = { "guard", "--allow-ephemeral-listen", "--", "cmd", NULL };
    parse_arguments(4, ephemeral, &parsed);
    check("--allow-ephemeral-listen is read", parsed.allow_ephemeral_listen);
    char *ephemeral_udp[] = { "guard", "--allow-ephemeral-udp-bind", "--", "cmd", NULL };
    parse_arguments(4, ephemeral_udp, &parsed);
    check("--allow-ephemeral-udp-bind is read", parsed.allow_ephemeral_udp_bind);
    char *plain[] = { "guard", "--", "cmd", NULL };
    parse_arguments(3, plain, &parsed);
    check("an unbound socket may not listen unless the option is given", !parsed.allow_ephemeral_listen);
    check("an unbound datagram socket may not connect or send unless the option is given",
          !parsed.allow_ephemeral_udp_bind);

    char *dangling_broker[] = { "guard", "--broker", NULL };
    check("a --broker with no value is a usage error", run_main(dangling_broker) == EXIT_CODE_USAGE);
    char *bad_broker[] = { "guard", "--broker", "not-an-endpoint", "--", "cmd", NULL };
    check("a broker endpoint that will not parse refuses the run",
          run_main(bad_broker) == EXIT_CODE_SETUP_ERROR);
}

/* Setup failures before the command runs. A fork result of 0 takes the child path. */
/* Runs the filter the child installed against one seccomp_data and answers what it returns.
 * A classic BPF program of this shape is four instruction forms: load a word of the data,
 * compare the accumulator with a constant, test bits of it, and return. Anything else is a
 * form this filter does not use, and answering zero for it makes the case fail rather than
 * quietly pass. Assumes a case has already run the child, so a filter was captured. */
static uint64_t filter_fifth_argument = 0;
static uint64_t filter_second_argument;
static uint64_t filter_third_argument;

static uint32_t run_captured_filter(const struct sock_filter *program, unsigned short length,
                                    uint32_t audit_arch, int syscall_number,
                                    uint64_t first_argument) {
    struct seccomp_data data;
    memset(&data, 0, sizeof(data));
    data.arch = audit_arch;
    data.nr = syscall_number;
    data.args[0] = first_argument;
    data.args[1] = filter_second_argument;
    data.args[2] = filter_third_argument;
    data.args[4] = filter_fifth_argument;
    uint32_t accumulator = 0;
    for (unsigned short at = 0; at < length; at++) {
        const struct sock_filter *instruction = &program[at];
        if (instruction->code == (BPF_LD | BPF_W | BPF_ABS)) {
            memcpy(&accumulator, (const char *)&data + instruction->k, sizeof(accumulator));
            continue;
        }
        if (instruction->code == (BPF_JMP | BPF_JEQ | BPF_K)) {
            at += (accumulator == instruction->k) ? instruction->jt : instruction->jf;
            continue;
        }
        if (instruction->code == (BPF_JMP | BPF_JSET | BPF_K)) {
            at += (accumulator & instruction->k) ? instruction->jt : instruction->jf;
            continue;
        }
        if (instruction->code == (BPF_JMP | BPF_JA)) {
            at += instruction->k;
            continue;
        }
        if (instruction->code == (BPF_RET | BPF_K)) {
            return instruction->k;
        }
        return 0;
    }
    return 0;
}

/* The first filter's answer for a call under the given ABI, with the first argument zero. */
static uint32_t filter_answer(uint32_t audit_arch, int syscall_number) {
    return run_captured_filter(bx->installed_filter, bx->installed_filter_length, audit_arch,
                               syscall_number, 0);
}

/* The first filter's answer for a call whose first argument, a descriptor, decides it: the
 * sendmsg exception is allowed only on the bootstrap descriptor and trapped on every other. */
static uint32_t filter_answer_fd(uint32_t audit_arch, int syscall_number, uint64_t first_argument) {
    return run_captured_filter(bx->installed_filter, bx->installed_filter_length, audit_arch,
                               syscall_number, first_argument);
}

/* The lockout filter's answer for a native-ABI call whose first argument is a descriptor. */
static uint32_t lockout_answer(int syscall_number, uint64_t first_argument) {
    return run_captured_filter(bx->installed_filter2, bx->installed_filter2_length,
                               GUARD_NATIVE_AUDIT_ARCH, syscall_number, first_argument);
}

/* What the two stacked filters answer together for a native-ABI call: the kernel takes the
 * action with the lowest value, so the composition is the smaller of the two answers. */
static uint32_t combined_answer(int syscall_number, uint64_t first_argument) {
    uint32_t first = filter_answer_fd(GUARD_NATIVE_AUDIT_ARCH, syscall_number, first_argument);
    uint32_t second = lockout_answer(syscall_number, first_argument);
    return first < second ? first : second;
}

/* Installs the filter by running the child far enough to hand it over, so that the checks
 * below have one to run. The exec stand-in ends the child, which is what a case expects. */
static void install_filter_for_inspection(void) {
    char *argv[] = { "guard", "--", "cmd", NULL };
    reset_behaviour();
    bx->fork_result = 0;
    bx->execvp_returns = 1;
    (void)run_main(argv);
}

/* What the filter does with each class of call. The filter is the whole of the guard's
 * reach: a syscall it allows is one the supervisor never sees, so the decision belongs to
 * this program and not only to the code that services a notification. */
/* The twelve-byte PROXY protocol version 2 signature, a copy so the test can recognise the
 * header the guard builds without reaching into the module's own constant. */
static const unsigned char PROXY_V2_SIGNATURE_FOR_TEST[12] = {
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
};

/* Drives one allowed stream connect with a broker configured, so connect_on_behalf redirects it,
 * and returns after service_once. The destination is 127.0.0.1 or 2001:db8::1 by the family. */
static void drive_broker_stream_connect(int family, uint16_t port, const char *rule_host) {
    reset_behaviour();
    configure_broker("127.0.0.1:3128");
    bx->notif_recv_family = family;
    bx->notif_recv_port = port;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule(rule_host, "443", false);
    service_once();
}

/* The broker handoff: with a broker configured, an allowed stream connect goes to the broker
 * rather than the destination, and a PROXY protocol v2 header naming the destination is sent
 * before the command's own bytes. */
static void test_broker_handoff(void) {
    check("a broker endpoint with an IPv4 address and port is accepted",
          configure_broker("127.0.0.1:3128"));
    check("a broker endpoint with a bracketed IPv6 address is accepted",
          configure_broker("[::1]:3128"));
    check("a broker endpoint with no port is refused", !configure_broker("127.0.0.1"));
    check("a broker endpoint whose bracket does not close is refused", !configure_broker("[::1"));
    check("a broker endpoint with an empty bracketed host is refused", !configure_broker("[]:3128"));
    check("a broker endpoint on port zero is refused", !configure_broker("127.0.0.1:0"));
    check("a broker endpoint whose port is not a number is refused",
          !configure_broker("127.0.0.1:abc"));
    check("a broker endpoint whose host is not an address is refused",
          !configure_broker("notanip:3128"));

    reset_behaviour();
    configure_broker("127.0.0.1:3128");
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->notif_recv_v4_addr = 0xC0000207; /* 192.0.2.7, a documentation address distinct from loopback */
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("192.0.2.7", "443", false);
    service_once();
    check("an allowed stream connect goes to the broker, not the destination",
          bx->connect_calls == 1 && bx->last_connect_port == 3128 &&
              bx->last_connect_family == AF_INET && bx->addfd_calls == 1 &&
              bx->last_answer_error == 0);
    uint16_t header_dst_port = 0;
    memcpy(&header_dst_port, &bx->captured_header[26], 2);
    check("the header names the IPv4 destination and port over a loopback source, not swapped",
          bx->captured_header_length == 28 &&
              memcmp(bx->captured_header, PROXY_V2_SIGNATURE_FOR_TEST, 12) == 0 &&
              bx->captured_header[13] == 0x11 &&
              bx->captured_header[16] == 127 && bx->captured_header[17] == 0 &&
              bx->captured_header[18] == 0 && bx->captured_header[19] == 1 &&
              bx->captured_header[20] == 192 && bx->captured_header[21] == 0 &&
              bx->captured_header[22] == 2 && bx->captured_header[23] == 7 &&
              ntohs(header_dst_port) == 443);

    drive_broker_stream_connect(AF_INET6, 443, "2001:db8::1");
    check("an IPv6 destination is carried in an IPv6 PROXY v2 header, distinct from the loopback source",
          bx->addfd_calls == 1 && bx->last_answer_error == 0 &&
              bx->captured_header_length == 52 && bx->captured_header[13] == 0x21 &&
              bx->captured_header[16] == 0 && bx->captured_header[31] == 1 &&
              bx->captured_header[32] == 0x20 && bx->captured_header[33] == 0x01 &&
              bx->captured_header[34] == 0x0d && bx->captured_header[35] == 0xb8 &&
              bx->captured_header[47] == 1);

    reset_behaviour();
    configure_broker("127.0.0.1:3128");
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "443", false);
    bx->send_fails = 1;
    service_once();
    check("a broker whose header cannot be sent refuses the connect and injects nothing",
          bx->last_answer_error == -ECONNREFUSED && bx->addfd_calls == 0);

    reset_behaviour();
    configure_broker("127.0.0.1:3128");
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 443;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "443", false);
    bx->send_short_once = 1;
    bx->send_eintr_once = 1;
    service_once();
    check("the header send retries a short write and an interruption, then completes",
          bx->addfd_calls == 1 && bx->last_answer_error == 0 && bx->send_calls >= 3 &&
              bx->captured_header_length == 28);
}

static void test_egress_filter(void) {
    constexpr uint32_t deny = SECCOMP_RET_USER_NOTIF;
    constexpr uint32_t lockout_deny = SECCOMP_RET_ERRNO | (EACCES & SECCOMP_RET_DATA);
    install_filter_for_inspection();
    check("the child hands the kernel a filter at all", bx->installed_filter_length > 0);

    check("a call under a foreign ABI is refused",
          filter_answer(FOREIGN_AUDIT_ARCH, __NR_read) == deny);
    check("an ordinary call under the native ABI is allowed",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_read) == SECCOMP_RET_ALLOW);

    check("io_uring_setup is refused",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_io_uring_setup) == deny);
    check("io_uring_enter is refused",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_io_uring_enter) == deny);
    check("io_uring_register is refused",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_io_uring_register) == deny);
    check("setsid is refused, so the command cannot leave the timeout's group",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_setsid) == deny);
    check("setpgid is refused, for the same reason",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_setpgid) == deny);

    check("connect is trapped to the supervisor",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_connect) == SECCOMP_RET_USER_NOTIF);
    check("socket is trapped to the supervisor",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_socket) == SECCOMP_RET_USER_NOTIF);
    check("listen is trapped to the supervisor, which runs it itself",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_listen) == SECCOMP_RET_USER_NOTIF);
    filter_fifth_argument = FAKE_ADDRESS_POINTER;
    check("a sendto that names a destination is trapped to the supervisor",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_sendto) == SECCOMP_RET_USER_NOTIF);
    filter_fifth_argument = (uint64_t)1 << 32;
    check("a sendto whose address pointer has only its high word set is trapped, not read as null",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_sendto) == SECCOMP_RET_USER_NOTIF);
    filter_fifth_argument = 0;
    check("a sendto with no destination is the send of a connected socket and is allowed",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_sendto) == SECCOMP_RET_ALLOW);
    check("sendmmsg is trapped to the supervisor",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_sendmmsg) == SECCOMP_RET_USER_NOTIF);
    check("sendmsg on the bootstrap descriptor is allowed, so the handoff is not parked",
          filter_answer_fd(GUARD_NATIVE_AUDIT_ARCH, __NR_sendmsg, FAKE_BOOTSTRAP_DESCRIPTOR)
              == SECCOMP_RET_ALLOW);
    check("sendmsg on any other descriptor is trapped to the supervisor",
          filter_answer_fd(GUARD_NATIVE_AUDIT_ARCH, __NR_sendmsg, FAKE_BOOTSTRAP_DESCRIPTOR + 1)
              == SECCOMP_RET_USER_NOTIF);
    check("sendmsg whose descriptor has a high word set is trapped, not read as the bootstrap one",
          filter_answer_fd(GUARD_NATIVE_AUDIT_ARCH, __NR_sendmsg,
                           ((uint64_t)1 << 32) | (uint64_t)FAKE_BOOTSTRAP_DESCRIPTOR)
              == SECCOMP_RET_USER_NOTIF);

    check("the lockout filter denies sendmsg on the bootstrap descriptor",
          lockout_answer(__NR_sendmsg, FAKE_BOOTSTRAP_DESCRIPTOR) == lockout_deny);
    check("the lockout filter leaves the trap in force on any other descriptor",
          lockout_answer(__NR_sendmsg, FAKE_BOOTSTRAP_DESCRIPTOR + 1) == SECCOMP_RET_ALLOW);
    check("the lockout filter reads the descriptor as two words, so a high word is not the bootstrap one",
          lockout_answer(__NR_sendmsg, ((uint64_t)1 << 32) | (uint64_t)FAKE_BOOTSTRAP_DESCRIPTOR)
              == SECCOMP_RET_ALLOW);
    check("the lockout filter does not touch a non-sendmsg call",
          lockout_answer(__NR_read, 0) == SECCOMP_RET_ALLOW);

    check("the two filters compose to a refusal on the bootstrap descriptor",
          combined_answer(__NR_sendmsg, FAKE_BOOTSTRAP_DESCRIPTOR) == lockout_deny);
    check("the two filters compose to a trap on any other descriptor",
          combined_answer(__NR_sendmsg, FAKE_BOOTSTRAP_DESCRIPTOR + 1) == SECCOMP_RET_USER_NOTIF);

    reset_behaviour();
    bx->dup2_fails = 1;
    bx->execvp_returns = 1;
    bx->fork_result = 0;
    (void)run_main((char *[]){ "guard", "--", "cmd", NULL });
    check("when the bootstrap descriptor cannot be moved, the original number is used",
          filter_answer_fd(GUARD_NATIVE_AUDIT_ARCH, __NR_sendmsg, FAKE_SOCKETPAIR_SECOND_END)
              == SECCOMP_RET_ALLOW);

    reset_behaviour();
    bx->getrlimit_result = -1;
    bx->execvp_returns = 1;
    bx->fork_result = 0;
    (void)run_main((char *[]){ "guard", "--", "cmd", NULL });
    check("with no descriptor limit to read, the bootstrap descriptor moves to the floor",
          filter_answer_fd(GUARD_NATIVE_AUDIT_ARCH, __NR_sendmsg, FAKE_BOOTSTRAP_DESCRIPTOR)
              == SECCOMP_RET_ALLOW);

    reset_behaviour();
    bx->rlimit_nofile_cur = FAKE_SMALL_NOFILE;
    bx->execvp_returns = 1;
    bx->fork_result = 0;
    (void)run_main((char *[]){ "guard", "--", "cmd", NULL });
    check("under a descriptor limit below the floor, the bootstrap descriptor stays within it",
          filter_answer_fd(GUARD_NATIVE_AUDIT_ARCH, __NR_sendmsg, FAKE_SMALL_BOOTSTRAP)
              == SECCOMP_RET_ALLOW);
}

static void test_child_setup_failures(void) {
    char *argv[] = { "guard", "--", "cmd", NULL };

    reset_behaviour();
    bx->socketpair_result = -1;
    check("a socketpair failure refuses the run", run_main(argv) == EXIT_CODE_SETUP_ERROR);

    char *verbose_argv[] = { "guard", "--verbose", "--", "cmd", NULL };
    reset_behaviour();
    bx->socketpair_result = -1;
    check("--verbose is accepted before the command", run_main(verbose_argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = -1;
    check("a fork failure refuses the run", run_main(argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = 0;
    bx->prctl_result = -1;
    check("a no_new_privs failure fails the child closed", run_main(argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = 0;
    bx->seccomp_listener_result = -1;
    check("a filter that will not install fails the child closed",
          run_main(argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = 0;
    bx->sendmsg_result = -1;
    check("a descriptor handoff that fails fails the child closed",
          run_main(argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = 0;
    bx->sendmsg_lockout_result = -1;
    check("a sendmsg lockout that will not install fails the child closed",
          run_main(argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = 0;
    bx->sendmsg_eintr_once = 1;
    bx->execvp_returns = 1;
    check("the child that hands over and cannot exec exits 127", run_main(argv) == EXIT_CODE_COMMAND_NOT_EXECUTABLE);
}

/* The parent path, taken with a fork result of FAKE_CHILD_PID. When the parent is never
 * handed the descriptor, the reap on the refusal path retries once; in the next case
 * the child died with a code of its own. On the normal path the recv retries, then the
 * first poll hangs up, and the reap retries once. */
static void test_parent_paths(void) {
    char *argv[] = { "guard", "--", "cmd", NULL };

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->recvmsg_result = -1;
    bx->waitpid_eintr_once = 1;
    check("a parent that is never handed the descriptor refuses the run",
          run_main(argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->recvmsg_result = -1;
    bx->recorded_child_status = (3 << WAIT_STATUS_EXIT_CODE_SHIFT);
    check("a refusal keeps the child's own non-zero exit code", run_main(argv) == 3);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->recvmsg_bad_cmsg = 1;
    check("a parent handed a malformed message refuses the run",
          run_main(argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->recvmsg_eintr_once = 1;
    bx->waitpid_eintr_once = 1;
    check("a parent supervises and then reaps the child, mapping its status",
          run_main(argv) == 0);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->waitpid_echild = 1;
    check("a status that cannot be read ends the run with PHB-ESTATUS, never with 0",
          run_main(argv) == EXIT_CODE_STATUS_UNREAD);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    (void)run_main(argv);
    check("the supervisor takes SIGCHLD's default before it forks, and gives nothing back itself",
          bx->child_signal_taken == 1 && bx->child_signal_restored == 0);

    reset_behaviour();
    bx->fork_result = 0;
    (void)run_main(argv);
    check("and the child gives back the disposition it inherited before it becomes the command",
          bx->child_signal_taken == 1 && bx->child_signal_restored == 1);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->recvmsg_result = -1;
    bx->waitpid_echild = 1;
    check("and a run refused before supervision with an unread status still ends refused",
          run_main(argv) == EXIT_CODE_SETUP_ERROR);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    check("the supervisor takes SIGTERM, SIGHUP, SIGINT and SIGQUIT, passes each on to the command while it exists and to no one once it is reaped",
          signals_taken_and_passed_on(argv) == SIGNALS_PASSED_ON);
}


/* Runs every case. stdout is line-buffered so a forked test-child never inherits a
 * partial buffer and re-emits it on exit, which would otherwise print every line several
 * times when stdout is a pipe rather than a terminal, as it is under CI. */
/* ------------------------------------------------------- the denial reporting */

/* Everything written to standard error between capture_stderr_begin and capture_stderr_end. */
static char captured_text[32768];
static int capture_file = -1;
static int capture_saved = -1;

int __real_dup2(int old_descriptor, int new_descriptor);

static void capture_stderr_begin(void) {
    char name[] = "/tmp/phobos-guard-unit-XXXXXX";
    fflush(stderr);
    capture_file = mkstemp(name);
    unlink(name);
    capture_saved = dup(STDERR_FILENO);
    __real_dup2(capture_file, STDERR_FILENO);
}

static const char *capture_stderr_end(void) {
    fflush(stderr);
    __real_dup2(capture_saved, STDERR_FILENO);
    close(capture_saved);
    lseek(capture_file, 0, SEEK_SET);
    ssize_t count = __real_read(capture_file, captured_text, sizeof(captured_text) - 1);
    captured_text[count < 0 ? 0 : count] = '\0';
    close(capture_file);
    return captured_text;
}

/* The words every line starts and ends with, so a case writes only what lies between them. */
#define LINE_START "Phobos Security Error: the program tried to illegally "
#define LINE_END " but was blocked by Phobos.\n"

/* Whether the text holds exactly this line. */
static bool holds_line(const char *text, const char *middle) {
    char line[1024];
    snprintf(line, sizeof(line), LINE_START "%s" LINE_END, middle);
    return strstr(text, line) != NULL;
}

/* How many lines of the report the text holds. */
static int count_report_lines(const char *text) {
    int lines = 0;
    for (const char *at = strstr(text, "Phobos Security Error"); at != NULL;
         at = strstr(at + 1, "Phobos Security Error")) {
        lines++;
    }
    return lines;
}

/* A socket address in the form the guard reads: IPv4 or IPv6, as text and a port. */
static struct sockaddr_storage address_of(const char *text, uint16_t port) {
    struct sockaddr_storage storage;
    memset(&storage, 0, sizeof(storage));
    struct sockaddr_in *v4 = (struct sockaddr_in *)&storage;
    struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&storage;
    if (inet_pton(AF_INET, text, &v4->sin_addr) == 1) {
        v4->sin_family = AF_INET;
        v4->sin_port = htons(port);
    } else {
        inet_pton(AF_INET6, text, &v6->sin6_addr);
        v6->sin6_family = AF_INET6;
        v6->sin6_port = htons(port);
    }
    return storage;
}

static void test_reporting_options(void) {
    struct guard_options parsed;
    char *all[] = { "guard", "--landlock-bin", "/x/enforcer", "--report-filesystem", "--group-lock-above",
                    "--broker-log-fd", "7", "--", "cmd", NULL };
    parse_arguments(9, all, &parsed);
    check("the reporter's four options are read",
          strcmp(parsed.landlock_bin, "/x/enforcer") == 0 && parsed.report_filesystem
              && parsed.group_lock_above && parsed.broker_log_descriptor == 7);
    char *plain[] = { "guard", "--", "cmd", NULL };
    parse_arguments(3, plain, &parsed);
    check("and none of them is on unless it is given",
          parsed.landlock_bin == NULL && !parsed.report_filesystem && !parsed.group_lock_above
              && parsed.broker_log_descriptor == NO_BROKER_LOG);

    char *dangling_bin[] = { "guard", "--landlock-bin", NULL };
    check("a --landlock-bin with no value is a usage error", run_main(dangling_bin) == EXIT_CODE_USAGE);
    char *dangling_fd[] = { "guard", "--broker-log-fd", NULL };
    check("a --broker-log-fd with no value is a usage error", run_main(dangling_fd) == EXIT_CODE_USAGE);
    char *word_fd[] = { "guard", "--broker-log-fd", "abc", "--", "cmd", NULL };
    check("a --broker-log-fd that is not a number is a usage error", run_main(word_fd) == EXIT_CODE_USAGE);
    char *empty_fd[] = { "guard", "--broker-log-fd", "", "--", "cmd", NULL };
    check("an empty --broker-log-fd is a usage error", run_main(empty_fd) == EXIT_CODE_USAGE);
    char *trailing_fd[] = { "guard", "--broker-log-fd", "3x", "--", "cmd", NULL };
    check("a --broker-log-fd with trailing text is a usage error", run_main(trailing_fd) == EXIT_CODE_USAGE);
    char *blank_fd[] = { "guard", "--broker-log-fd", " 7", "--", "cmd", NULL };
    check("a --broker-log-fd with leading blank is a usage error", run_main(blank_fd) == EXIT_CODE_USAGE);
    char *plus_fd[] = { "guard", "--broker-log-fd", "+7", "--", "cmd", NULL };
    check("a --broker-log-fd with a plus sign is a usage error", run_main(plus_fd) == EXIT_CODE_USAGE);
    char *stream_fd[] = { "guard", "--broker-log-fd", "2", "--", "cmd", NULL };
    check("a --broker-log-fd naming a standard stream is a usage error", run_main(stream_fd) == EXIT_CODE_USAGE);
    char *negative_fd[] = { "guard", "--broker-log-fd", "-1", "--", "cmd", NULL };
    check("a negative --broker-log-fd is a usage error", run_main(negative_fd) == EXIT_CODE_USAGE);
    char *huge_fd[] = { "guard", "--broker-log-fd", "99999999999", "--", "cmd", NULL };
    check("a --broker-log-fd beyond an int is a usage error", run_main(huge_fd) == EXIT_CODE_USAGE);
}

static void test_report_module(void) {
    reset_behaviour();
    struct sockaddr_storage v4 = address_of("93.184.216.34", 443);
    struct destination where = read_destination(&v4);
    capture_stderr_begin();
    report_refused_endpoint("connect to", &where, false);
    report_refused_endpoint("connect to", &where, false);
    report_refused_endpoint("send to", &where, true);
    const char *out = capture_stderr_end();
    check("a refused stream destination is one line naming the endpoint over TCP, once",
          holds_line(out, "connect to the Endpoint 93.184.216.34:443 over TCP") && count_report_lines(out) == 2);
    check("and a refused datagram destination names it over UDP",
          holds_line(out, "send to the Endpoint 93.184.216.34:443 over UDP"));

    reset_behaviour();
    struct sockaddr_storage v6 = address_of("2001:db8::1", 53);
    where = read_destination(&v6);
    capture_stderr_begin();
    report_refused_endpoint("send to", &where, true);
    out = capture_stderr_end();
    check("an IPv6 endpoint is bracketed", holds_line(out, "send to the Endpoint [2001:db8::1]:53 over UDP"));

    reset_behaviour();
    struct sockaddr_storage unix_address;
    memset(&unix_address, 0, sizeof(unix_address));
    struct sockaddr_un *un = (struct sockaddr_un *)&unix_address;
    un->sun_family = AF_UNIX;
    strcpy(un->sun_path, "/run/x.sock");
    capture_stderr_begin();
    report_refused_socket_file(&unix_address, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 12));
    out = capture_stderr_end();
    check("a refused UNIX connect names the socket file by its path",
          holds_line(out, "connect to the Socket File '/run/x.sock'"));

    reset_behaviour();
    memset(un->sun_path, 0, sizeof(un->sun_path));
    strcpy(un->sun_path + 1, "abstract");
    capture_stderr_begin();
    report_refused_socket_file(&unix_address, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 10));
    report_refused_socket_file(&unix_address, (socklen_t)offsetof(struct sockaddr_un, sun_path));
    out = capture_stderr_end();
    check("an abstract name, which is no file, and an address with no path are not reported",
          count_report_lines(out) == 0);

    reset_behaviour();
    memset(un->sun_path, 'a', sizeof(un->sun_path));
    capture_stderr_begin();
    report_refused_socket_file(&unix_address, sizeof(struct sockaddr_un));
    out = capture_stderr_end();
    check("a path that fills the whole address, with no NUL, is cut at its length and reported",
          count_report_lines(out) == 1 && strstr(out, "the Socket File 'aaaaaaaa") != NULL);

    reset_behaviour();
    capture_stderr_begin();
    report_refused_socket_kind(AF_INET, SOCK_RAW | SOCK_CLOEXEC);
    report_refused_socket_kind(AF_PACKET, SOCK_DGRAM);
    report_refused_socket_kind(AF_INET6, SOCK_DGRAM);
    report_refused_socket_kind(AF_UNIX, SOCK_RAW);
    report_refused_socket_kind(AF_PACKET, SOCK_STREAM);
    out = capture_stderr_end();
    check("a raw socket is named by its kind, its domain and its type",
          holds_line(out, "open the Socket Type raw (AF_INET, SOCK_RAW)"));
    check("a packet socket is named by its domain",
          holds_line(out, "open the Socket Type packet (AF_PACKET, SOCK_DGRAM)"));
    check("an ICMP socket is the refused kind that is neither", holds_line(out, "open the Socket Type icmp (AF_INET6, SOCK_DGRAM)"));
    check("a domain or type the report does not name is written as a number",
          holds_line(out, "open the Socket Type raw (domain 1, SOCK_RAW)")
              && holds_line(out, "open the Socket Type packet (AF_PACKET, type 1)"));

    reset_behaviour();
    capture_stderr_begin();
    report_refused_listen();
    out = capture_stderr_end();
    check("a refused listen on a socket bound to no port names the port the kernel would choose",
          holds_line(out, "listen on the Port chosen by the kernel over TCP"));
}

/* A broker log line for the case: the backend, the termination state, the host name or "-", the
 * address and the port, with no token. */
static void broker_line(const char *backend, const char *state, const char *host_hex, const char *address,
                        const char *port) {
    char line[1024];
    snprintf(line, sizeof(line), "PHB-BROKER %s %s %s %s %s -", backend, state, host_hex, address, port);
    handle_broker_log_line(line, strlen(line));
}

static void test_broker_log_lines(void) {
    reset_behaviour();
    capture_stderr_begin();
    broker_line("refuse", "PR", "6578616d706c652e6f7267", "93.184.216.34", "443");
    const char *out = capture_stderr_end();
    check("a refused host name is reported with the port, its hex in either case",
          holds_line(out, "connect to the Host 'example.org' on Port 443"));

    reset_behaviour();
    capture_stderr_begin();
    broker_line("refuse", "PR", "6576696C0A6E616D65", "10.0.0.1", "443");
    out = capture_stderr_end();
    check("a control byte in a host name is quoted, never printed", strstr(out, "the Host $'evil\\nname' on Port 443") != NULL);

    reset_behaviour();
    capture_stderr_begin();
    broker_line("refuse", "PR", "-", "93.184.216.34", "443");
    broker_line("refuse", "PR", "-", "2001:db8::1", "8443");
    out = capture_stderr_end();
    check("a refusal with no host name names the endpoint the guard handed over",
          holds_line(out, "connect to the Endpoint 93.184.216.34:443 over TCP")
              && holds_line(out, "connect to the Endpoint [2001:db8::1]:8443 over TCP"));

    reset_behaviour();
    capture_stderr_begin();
    broker_line("to_ip", "PR", "6578616D706C652E6F7267", "93.184.216.34", "443");
    out = capture_stderr_end();
    check("a termination state that starts with PR is a refusal whatever the backend",
          holds_line(out, "connect to the Host 'example.org' on Port 443"));

    reset_behaviour();
    capture_stderr_begin();
    broker_line("to_dst", "SC", "6578616D706C652E6F7267", "93.184.216.34", "443");
    broker_line("refuse", "PR", "zz", "93.184.216.34", "443");
    broker_line("refuse", "PR", "6578616D706C65", "93.184.216.34", "0");
    broker_line("refuse", "PR", "6578616D706C65", "93.184.216.34", "65536");
    broker_line("refuse", "PR", "6578616D706C65", "93.184.216.34", "12x");
    broker_line("refuse", "PR", "6578616D706C65", "93.184.216.34", "");
    broker_line("refuse", "PR", "6578616D706C65", "93.184.216.34", "123456");
    broker_line("refuse", "PR", "6578616", "93.184.216.34", "443");
    broker_line("refuse", "PR", "", "93.184.216.34", "443");
    broker_line("refuse", "PR", "6500", "93.184.216.34", "443");
    broker_line("refuse", "PR", "-", "not-an-address", "443");
    out = capture_stderr_end();
    check("a connection the broker allowed, and every malformed line, print nothing", count_report_lines(out) == 0);
    reset_behaviour();
    capture_stderr_begin();
    broker_line("refuse", "PR", "6578616D706C65", "not-an-address", "443");
    out = capture_stderr_end();
    check("a host name is reported whatever the address beside it, which a host line never prints",
          holds_line(out, "connect to the Host 'example' on Port 443"));

    reset_behaviour();
    capture_stderr_begin();
    handle_broker_log_line("PHB-BROKER refuse PR zz 1.2.3.4 443", 35);
    handle_broker_log_line("PHB-BROKER refuse PR - 1.2.3.4 443 - extra", 42);
    handle_broker_log_line("OTHER refuse PR - 1.2.3.4 443 -", 31);
    out = capture_stderr_end();
    check("a line with too few fields, too many or another marker prints nothing", count_report_lines(out) == 0);

    reset_behaviour();
    capture_stderr_begin();
    const char unresolved[] = "PHB-BROKER-UNRESOLVED broker PR 616c6c6f7765642e6578616d706c65 1.2.3.4 443 -";
    handle_broker_log_line(unresolved, strlen(unresolved));
    out = capture_stderr_end();
    check("a refusal under the marker the broker writes when it cannot resolve an allowed host prints nothing",
          count_report_lines(out) == 0);

    reset_behaviour();
    char overlong[BROKER_LOG_LINE_MAXIMUM + 8];
    memset(overlong, 'a', sizeof(overlong));
    capture_stderr_begin();
    handle_broker_log_line(overlong, sizeof(overlong));
    out = capture_stderr_end();
    check("a line longer than the limit is ignored", count_report_lines(out) == 0);

    reset_behaviour();
    char longest_host[2 * 253 + 1];
    memset(longest_host, '6', sizeof(longest_host) - 1);
    longest_host[sizeof(longest_host) - 1] = '\0';
    capture_stderr_begin();
    broker_line("refuse", "PR", longest_host, "1.2.3.4", "443");
    out = capture_stderr_end();
    check("a host name of the longest length a host name has is reported", count_report_lines(out) == 1);
    char too_long_host[2 * 254 + 1];
    memset(too_long_host, '6', sizeof(too_long_host) - 1);
    too_long_host[sizeof(too_long_host) - 1] = '\0';
    reset_behaviour();
    capture_stderr_begin();
    broker_line("refuse", "PR", too_long_host, "1.2.3.4", "443");
    out = capture_stderr_end();
    check("and one byte more is not", count_report_lines(out) == 0);
}

static void test_broker_log_pipe(void) {
    int pipe_ends[2];
    reset_behaviour();
    check("a pipe can be made for the broker log, read without blocking as the guard reads it",
          pipe2(pipe_ends, O_NONBLOCK) == 0);
    const char first_half[] = "PHB-BROKER refuse PR 6578616D706C65";
    const char second_half[] = "2E6F7267 93.184.216.34 443 -\n";
    capture_stderr_begin();
    check("a half line is written", write(pipe_ends[1], first_half, strlen(first_half)) > 0);
    drain_broker_log(pipe_ends[0]);
    const char *out = capture_stderr_end();
    check("a line that is not complete yet prints nothing", count_report_lines(out) == 0);
    capture_stderr_begin();
    check("the rest of the line is written", write(pipe_ends[1], second_half, strlen(second_half)) > 0);
    drain_broker_log(pipe_ends[0]);
    out = capture_stderr_end();
    check("and the line is reported once it is whole",
          holds_line(out, "connect to the Host 'example.org' on Port 443"));

    char big[1100];
    memset(big, 'a', sizeof(big) - 1);
    big[sizeof(big) - 1] = '\n';
    const char valid[] = "PHB-BROKER refuse PR - 10.0.0.9 443 -\n";
    capture_stderr_begin();
    check("an overlong line is written", write(pipe_ends[1], big, sizeof(big)) > 0);
    check("and a valid one after it", write(pipe_ends[1], valid, strlen(valid)) > 0);
    drain_broker_log(pipe_ends[0]);
    out = capture_stderr_end();
    check("an overlong line is dropped whole and the valid one after it is reported",
          count_report_lines(out) == 1 && holds_line(out, "connect to the Endpoint 10.0.0.9:443 over TCP"));

    capture_stderr_begin();
    check("an overlong line without its newline is written", write(pipe_ends[1], big, sizeof(big) - 1) > 0);
    drain_broker_log(pipe_ends[0]);
    check("and its newline later", write(pipe_ends[1], "\n", 1) > 0);
    drain_broker_log(pipe_ends[0]);
    out = capture_stderr_end();
    check("the rest of a dropped line is dropped too", count_report_lines(out) == 0);

    capture_stderr_begin();
    const char exact[] = "PHB-BROKER refuse PR - 10.0.0.8 443 -\n";
    check("a line is written for an interrupted read", write(pipe_ends[1], exact, strlen(exact)) > 0);
    bx->read_eintr_once = 1;
    drain_broker_log(pipe_ends[0]);
    out = capture_stderr_end();
    check("a read that a signal interrupts is made again", holds_line(out, "connect to the Endpoint 10.0.0.8:443 over TCP"));

    int null_device = open("/dev/null", O_RDONLY);
    reset_behaviour();
    check("a descriptor that is not a pipe is not adopted", !adopt_broker_log(null_device));
    check("nor is one that is not open", !adopt_broker_log(-1));
    reset_behaviour();
    check("a pipe is adopted", adopt_broker_log(pipe_ends[0]) && bx->fcntl_calls == 4);
    check("the adopted pipe is close-on-exec, so the command never inherits the writable end",
          (bx->fcntl_setfd_value & FD_CLOEXEC) != 0);
    check("and non-blocking, so a full pipe never stops the guard", (bx->fcntl_setfl_value & O_NONBLOCK) != 0);
    for (int failing = 1; failing <= 4; failing++) {
        reset_behaviour();
        bx->fcntl_fail_at = failing;
        check("a pipe is not adopted when one of the four fcntl calls fails", !adopt_broker_log(pipe_ends[0]));
    }
    close(null_device);
    close(pipe_ends[0]);
    close(pipe_ends[1]);
}

/* ------------------------------------------------- the broker's tokens and the wait for them */

/* The hex of a token, as the broker logs it, into hex, which holds 2 * BROKER_TOKEN_SIZE + 1 bytes. */
static void token_hex(const uint8_t *token, char *hex) {
    for (size_t index = 0; index < BROKER_TOKEN_SIZE; index++) {
        snprintf(hex + 2 * index, 3, "%02x", token[index]);
    }
}

/* A broker line for a refused plain connection to 10.0.0.1:443 that carries the given token text. */
static void token_line(char *line, size_t size, const char *token_text) {
    snprintf(line, size, "PHB-BROKER refuse PR - 10.0.0.1 443 %s\n", token_text);
}

/* Hands the given line to the guard's parser, without its newline. */
static void feed_token_line(const char *token_text) {
    char line[256];
    token_line(line, sizeof(line), token_text);
    handle_broker_log_line(line, strlen(line) - 1);
}

/* Reserves a token and hands it over, as a handoff whose header was sent whole does, writing its hex.
 * Answers whether a token was reserved. */
static bool hand_one(char *hex) {
    uint8_t token[BROKER_TOKEN_SIZE];
    if (!reserve_broker_token(token)) {
        return false;
    }
    hand_broker_token();
    token_hex(token, hex);
    return true;
}

/* Whether the wait at the end finds nothing to wait for: it is run with every poll reporting a hangup,
 * so it ends on its first poll if it makes one, and it answers whether it made none. */
static bool settles_without_waiting(int descriptor) {
    bx->settle_poll_calls = 0;
    bx->settle_poll_hangup = 1;
    settle_broker_log(descriptor);
    bx->settle_poll_hangup = 0;
    return bx->settle_poll_calls == 0;
}

/* The milliseconds settle_broker_log took on the descriptor, read from the real clock. */
static long long settle_and_time(int descriptor) {
    struct timespec before;
    struct timespec after;
    __real_clock_gettime(CLOCK_MONOTONIC, &before);
    settle_broker_log(descriptor);
    __real_clock_gettime(CLOCK_MONOTONIC, &after);
    return (long long)(after.tv_sec - before.tv_sec) * 1000 + (after.tv_nsec - before.tv_nsec) / 1000000;
}

/* Arranges an allowed stream connect to 192.0.2.7:443 (or the IPv6 rule host) with a broker and its pipe
 * configured, so the handoff carries a token; the case then sets what it varies and calls service_once. */
static void arrange_tokened_connect(int family, const char *rule_host, int pipe_read_end) {
    reset_behaviour();
    configure_broker("127.0.0.1:3128");
    configure_broker_log(pipe_read_end);
    bx->notif_recv_family = family;
    bx->notif_recv_port = 443;
    bx->notif_recv_v4_addr = 0xC0000207;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, FD_TYPE_STREAM);
    remember_rule(rule_host, "443", false);
}

static void test_broker_token_handoff(void) {
    int pipe_ends[2];
    check("a pipe can be made for the token cases", pipe2(pipe_ends, O_NONBLOCK) == 0);

    arrange_tokened_connect(AF_INET, "192.0.2.7", pipe_ends[0]);
    service_once();
    check("with a broker pipe, the IPv4 header carries the token as a UNIQUE_ID TLV after the addresses",
          bx->addfd_calls == 1 && bx->last_answer_error == 0 && bx->captured_header_length == 55
              && bx->captured_header[14] == 0 && bx->captured_header[15] == 39
              && bx->captured_header[28] == 0x05 && bx->captured_header[29] == 0
              && bx->captured_header[30] == 24);
    bool first_sequence = true;
    for (size_t index = 31; index < 39; index++) {
        first_sequence = first_sequence && bx->captured_header[index] == 0;
    }
    check("the first handoff's token opens with sequence number zero", first_sequence);
    char hex[2 * BROKER_TOKEN_SIZE + 1];
    token_hex(&bx->captured_header[31], hex);
    check("a handoff whose line has not come back is waited for", !settles_without_waiting(pipe_ends[0]));
    capture_stderr_begin();
    feed_token_line(hex);
    const char *out = capture_stderr_end();
    check("its line, refused, is worded as before",
          holds_line(out, "connect to the Endpoint 10.0.0.1:443 over TCP"));
    check("and once it has come back the wait at the end has nothing to wait for",
          settles_without_waiting(pipe_ends[0]));

    arrange_tokened_connect(AF_INET6, "2001:db8::1", pipe_ends[0]);
    service_once();
    check("the IPv6 header carries the token too, its length field naming the addresses and the TLV",
          bx->captured_header_length == 79 && bx->captured_header[14] == 0
              && bx->captured_header[15] == 63 && bx->captured_header[52] == 0x05
              && bx->captured_header[54] == 24);

    drive_broker_stream_connect(AF_INET, 443, "127.0.0.1");
    check("without a broker pipe the header carries no token", bx->captured_header_length == 28);

    arrange_tokened_connect(AF_INET, "192.0.2.7", pipe_ends[0]);
    bx->getrandom_fails = 1;
    service_once();
    check("a token the kernel gives no random bytes for is left out, and the connection is still made",
          bx->captured_header_length == 28 && bx->addfd_calls == 1 && bx->last_answer_error == 0);

    arrange_tokened_connect(AF_INET, "192.0.2.7", pipe_ends[0]);
    bx->send_fails = 1;
    service_once();
    check("a token whose header could not be sent is never waited for",
          bx->last_answer_error == -ECONNREFUSED && settles_without_waiting(pipe_ends[0]));
    close(pipe_ends[0]);
    close(pipe_ends[1]);
}

static void test_broker_token_answers(void) {
    int pipe_ends[2];
    char first[2 * BROKER_TOKEN_SIZE + 1];
    char second[2 * BROKER_TOKEN_SIZE + 1];
    char unhanded[2 * BROKER_TOKEN_SIZE + 1];
    uint8_t token[BROKER_TOKEN_SIZE];
    check("a pipe can be made for the answer cases", pipe2(pipe_ends, O_NONBLOCK) == 0);

    reset_behaviour();
    check("two tokens are reserved and handed over", hand_one(first) && hand_one(second));
    check("their random parts differ", strcmp(first + 16, second + 16) != 0);
    check("their sequence numbers are zero and one",
          strncmp(first, "0000000000000000", 16) == 0 && strncmp(second, "0000000000000001", 16) == 0);
    check("the third token is reserved but never handed over", reserve_broker_token(token));
    token_hex(token, unhanded);
    char wrong_nonce[sizeof(second)];
    memcpy(wrong_nonce, second, sizeof(second));
    wrong_nonce[2 * BROKER_TOKEN_SIZE - 1] = wrong_nonce[2 * BROKER_TOKEN_SIZE - 1] == '0' ? '1' : '0';
    char beyond[sizeof(second)];
    memcpy(beyond, second, sizeof(second));
    beyond[15] = '9';
    char not_hex[sizeof(second)];
    memset(not_hex, 'z', sizeof(not_hex) - 1);
    not_hex[sizeof(not_hex) - 1] = '\0';
    char not_hex_low[sizeof(second)];
    memcpy(not_hex_low, second, sizeof(second));
    not_hex_low[1] = 'z';
    capture_stderr_begin();
    feed_token_line("-");
    feed_token_line("00");
    feed_token_line(not_hex);
    feed_token_line(not_hex_low);
    feed_token_line(beyond);
    feed_token_line(unhanded);
    feed_token_line(wrong_nonce);
    feed_token_line(first);
    feed_token_line(first);
    const char *out = capture_stderr_end();
    check("every line is still worded on its own fields, whatever its token",
          count_report_lines(out) >= 1 && holds_line(out, "connect to the Endpoint 10.0.0.1:443 over TCP"));
    check("no token, a short one, one not hex, one past the last handed over, one never handed over, one "
          "whose random part differs, and the first one twice leave the second unanswered",
          !settles_without_waiting(pipe_ends[0]));
    capture_stderr_begin();
    feed_token_line(second);
    (void)capture_stderr_end();
    check("and the second one's own line answers it", settles_without_waiting(pipe_ends[0]));

    reset_behaviour();
    char hex[2 * BROKER_TOKEN_SIZE + 1];
    char last[2 * BROKER_TOKEN_SIZE + 1];
    bool all = true;
    capture_stderr_begin();
    for (int index = 0; index < 65; index++) {
        all = all && hand_one(hex);
        feed_token_line(hex);
    }
    memcpy(last, hex, sizeof(hex));
    (void)capture_stderr_end();
    check("more handoffs than the first room holds are each counted back", all && settles_without_waiting(pipe_ends[0]));
    check("the sixty-fifth carries sequence number sixty-four", strncmp(last, "0000000000000040", 16) == 0);

    reset_behaviour();
    bx->getrandom_eintr_once = 1;
    bx->getrandom_short_once = 1;
    check("a draw of random bytes that is interrupted or short is made again", hand_one(hex));

    reset_behaviour();
    bx->getrandom_fails = 1;
    check("a token the kernel gives no random bytes for is not reserved", !reserve_broker_token(token));
    bx->getrandom_fails = 0;
    check("and counting stays lost for the rest of the run", !reserve_broker_token(token));
    check("so the wait at the end waits, though nothing was handed over", !settles_without_waiting(pipe_ends[0]));

    reset_behaviour();
    bx->realloc_fails = 1;
    check("a token there is no room for is not reserved", !reserve_broker_token(token));

    reset_behaviour();
    broker_token_limit_for_tests(1);
    check("the most handoffs the guard keeps count of are reserved", reserve_broker_token(token));
    check("and one more is not", !reserve_broker_token(token));
    close(pipe_ends[0]);
    close(pipe_ends[1]);
}

static void test_broker_settle(void) {
    int pipe_ends[2];
    char hex[2 * BROKER_TOKEN_SIZE + 1];
    char line[256];
    check("a pipe can be made for the settle cases", pipe2(pipe_ends, O_NONBLOCK) == 0);

    reset_behaviour();
    check("a run that handed nothing over does not wait", settles_without_waiting(pipe_ends[0]));

    reset_behaviour();
    forward_signals_to(FAKE_CHILD_PID);
    check("a token is handed over before a signal comes", hand_one(hex));
    bx->signal_handler[SIGTERM](SIGTERM);
    check("a forwarded signal is remembered", forwarded_signal_arrived());
    check("and a run being ended by a signal does not wait, though a token is outstanding",
          settles_without_waiting(pipe_ends[0]));

    reset_behaviour();
    forward_signals_to(FAKE_CHILD_PID);
    char other_hex[2 * BROKER_TOKEN_SIZE + 1];
    check("two tokens are handed over for an interrupted wait", hand_one(hex) && hand_one(other_hex));
    token_line(line, sizeof(line), hex);
    bx->settle_line_fd = pipe_ends[1];
    snprintf(bx->settle_line, sizeof(bx->settle_line), "%s", line);
    bx->settle_poll_eintr_once = 1;
    bx->settle_poll_signal = 1;
    sigset_t before_settle;
    sigset_t after_settle;
    sigprocmask(SIG_BLOCK, NULL, &before_settle);
    capture_stderr_begin();
    settle_broker_log(pipe_ends[0]);
    const char *interrupted = capture_stderr_end();
    sigprocmask(SIG_BLOCK, NULL, &after_settle);
    check("a signal that interrupts the wait ends it", bx->settle_poll_calls == 1);
    check("the forwarded signals are blocked while the guard decides to wait, and let in by the wait alone",
          bx->settle_signal_blocked && bx->settle_mask_admits);
    check("and given back as they were once it is done",
          sigismember(&before_settle, SIGTERM) == sigismember(&after_settle, SIGTERM));
    check("a line that came as the signal ended the wait is still read before the guard gives up",
          holds_line(interrupted, "connect to the Endpoint 10.0.0.1:443 over TCP"));

    reset_behaviour();
    check("a token is handed over for an interruption with no signal", hand_one(hex));
    broker_log_grace_for_tests(40);
    bx->settle_poll_eintr_once = 1;
    long long took = settle_and_time(pipe_ends[0]);
    check("an interruption with no signal waits again, for what is left of the grace",
          bx->settle_poll_calls == 2 && bx->settle_poll_last_timeout > 0
              && bx->settle_poll_last_timeout <= 40 && took >= 30 && took < 1000);

    reset_behaviour();
    check("a token is handed over for a failing poll", hand_one(hex));
    bx->settle_poll_error = 1;
    settle_broker_log(pipe_ends[0]);
    check("a poll that fails ends the wait", bx->settle_poll_calls == 1);

    reset_behaviour();
    check("a token is handed over for a line that comes late", hand_one(hex));
    token_line(line, sizeof(line), hex);
    bx->settle_line_fd = pipe_ends[1];
    snprintf(bx->settle_line, sizeof(bx->settle_line), "%s", line);
    capture_stderr_begin();
    took = settle_and_time(pipe_ends[0]);
    const char *out = capture_stderr_end();
    check("a refusal the broker logs after supervision ended is still read and worded, and the wait then "
          "ends at once",
          holds_line(out, "connect to the Endpoint 10.0.0.1:443 over TCP") && bx->settle_poll_calls == 1
              && took < 1000);

    reset_behaviour();
    check("a token is handed over for a line that never comes", hand_one(hex));
    broker_log_grace_for_tests(30);
    took = settle_and_time(pipe_ends[0]);
    check("a line that never comes is waited for no longer than the grace",
          bx->settle_poll_calls == 1 && took >= 20 && took < 1000);

    reset_behaviour();
    check("a token is handed over for a grace that is already gone", hand_one(hex));
    broker_log_grace_for_tests(0);
    settle_broker_log(pipe_ends[0]);
    check("with no grace left there is no wait", bx->settle_poll_calls == 0);

    reset_behaviour();
    check("a token is handed over for a clock that cannot be read", hand_one(hex));
    bx->clock_fail_at = 1;
    settle_broker_log(pipe_ends[0]);
    check("a clock that cannot be read when the wait begins means no wait",
          bx->settle_poll_calls == 0 && bx->clock_calls == 1);
    reset_behaviour();
    check("a token is handed over for a clock that fails later", hand_one(hex));
    bx->clock_fail_at = 2;
    settle_broker_log(pipe_ends[0]);
    check("and one that cannot be read for the time left ends it", bx->settle_poll_calls == 0 && bx->clock_calls == 2);

    int closing[2];
    reset_behaviour();
    check("a pipe can be made whose writer closes", pipe2(closing, O_NONBLOCK) == 0);
    char other[2 * BROKER_TOKEN_SIZE + 1];
    check("two tokens are handed over for a pipe that hangs up", hand_one(hex) && hand_one(other));
    token_line(line, sizeof(line), hex);
    bx->settle_line_fd = closing[1];
    bx->settle_close_after_write = 1;
    snprintf(bx->settle_line, sizeof(bx->settle_line), "%s", line);
    capture_stderr_begin();
    settle_broker_log(closing[0]);
    out = capture_stderr_end();
    check("a pipe that hangs up with a line in it is read before the wait gives up on it",
          holds_line(out, "connect to the Endpoint 10.0.0.1:443 over TCP") && bx->settle_poll_calls == 2);
    close(closing[0]);

    reset_behaviour();
    static char filler[4096];
    memset(filler, 'x', sizeof(filler) - 1);
    filler[sizeof(filler) - 1] = '\n';
    while (write(pipe_ends[1], filler, sizeof(filler)) > 0) {
    }
    check("a full pipe is drained a bounded number of reads at a time", drain_broker_log(pipe_ends[0]));
    check("and the next drain finds it empty", !drain_broker_log(pipe_ends[0]));
    close(pipe_ends[0]);
    close(pipe_ends[1]);
}

static void test_broker_pipe_hangup_in_supervise(void) {
    int pipe_ends[2];
    char hex[2 * BROKER_TOKEN_SIZE + 1];
    check("a pipe can be made for the hangup cases", pipe2(pipe_ends, O_NONBLOCK) == 0);

    reset_behaviour();
    configure_broker_log(pipe_ends[0]);
    check("a token is handed over before a hangup with bytes", hand_one(hex));
    bx->broker_revents = POLLIN | POLLHUP;
    bx->settle_poll_hangup = 1;
    supervise(FAKE_NOTIFY_DESCRIPTOR);
    check("a pipe that hung up with bytes in it is kept, so the wait at the end still reads it",
          bx->settle_poll_calls == 1);

    reset_behaviour();
    configure_broker_log(pipe_ends[0]);
    check("a token is handed over before a bare hangup", hand_one(hex));
    bx->broker_revents = POLLHUP;
    bx->settle_poll_hangup = 1;
    supervise(FAKE_NOTIFY_DESCRIPTOR);
    check("a pipe that hung up with nothing in it is let go of, so nothing waits on it",
          bx->settle_poll_calls == 0);
    close(pipe_ends[0]);
    close(pipe_ends[1]);
}

/* The answer of the first filter an installed program holds to a call number, under the native ABI. */
static uint32_t built_answer(const struct sock_filter *program, unsigned short length, int number) {
    return run_captured_filter(program, length, GUARD_NATIVE_AUDIT_ARCH, number, 0);
}

/* How many instructions the virtual groups' traps take, and whether a call number is one of them. */
static size_t group_trap_length(void) {
    struct sock_filter scratch[GROUP_TRAPS_MAXIMUM];
    return append_group_traps(scratch);
}

static bool is_group_number(int number) {
    return number == __NR_getpgid || number == __NR_getsid || number == __NR_kill
#ifdef __NR_getpgrp
           || number == __NR_getpgrp
#endif
        ;
}

static void test_filter_modes(void) {
    struct sock_filter none[GUARD_FILTER_MAXIMUM];
    struct sock_filter network[GUARD_FILTER_MAXIMUM];
    struct sock_filter filesystem[GUARD_FILTER_MAXIMUM];
    size_t none_length = build_connect_filter(none, FAKE_BOOTSTRAP_DESCRIPTOR, GUARD_REPORT_NONE);
    size_t network_length = build_connect_filter(network, FAKE_BOOTSTRAP_DESCRIPTOR, GUARD_REPORT_NETWORK);
    size_t filesystem_length = build_connect_filter(filesystem, FAKE_BOOTSTRAP_DESCRIPTOR, GUARD_REPORT_FILESYSTEM);
    check("the network mode adds one trap, two instructions, for each of bind and the arming call",
          network_length == none_length + group_trap_length() + 2 * REPORT_NETWORK_TRAPPED_CALL_COUNT);
    check("the filesystem mode adds one trap for each call the reporter watches",
          filesystem_length == none_length + group_trap_length() + 2 * REPORT_TRAPPED_CALL_COUNT);
    check("and the longest of them fits in the room for a filter", filesystem_length < GUARD_FILTER_MAXIMUM);

    bool network_differs_only_on_its_set = true;
    bool filesystem_differs_only_on_its_set = true;
    bool network_traps_are_notifications = true;
    for (int number = 0; number < 600; number++) {
        uint32_t base = built_answer(none, (unsigned short)none_length, number);
        bool in_network = false;
        for (size_t index = 0; index < REPORT_NETWORK_TRAPPED_CALL_COUNT; index++) {
            in_network = in_network || REPORT_NETWORK_TRAPPED_CALLS[index] == number;
        }
        bool in_filesystem = false;
        for (size_t index = 0; index < REPORT_TRAPPED_CALL_COUNT; index++) {
            in_filesystem = in_filesystem || REPORT_TRAPPED_CALLS[index] == number;
        }
        uint32_t network_answer = built_answer(network, (unsigned short)network_length, number);
        uint32_t filesystem_answer = built_answer(filesystem, (unsigned short)filesystem_length, number);
        network_differs_only_on_its_set = network_differs_only_on_its_set
            && ((network_answer != base) == ((in_network || is_group_number(number)) && base != SECCOMP_RET_USER_NOTIF));
        filesystem_differs_only_on_its_set = filesystem_differs_only_on_its_set
            && ((filesystem_answer != base) == ((in_filesystem || is_group_number(number)) && base != SECCOMP_RET_USER_NOTIF));
        if (in_network || is_group_number(number)) {
            network_traps_are_notifications = network_traps_are_notifications && network_answer == SECCOMP_RET_USER_NOTIF;
        }
    }
    check("the network mode answers differently from none on those two calls only", network_differs_only_on_its_set);
    check("the filesystem mode answers differently from none on the reporter's calls only",
          filesystem_differs_only_on_its_set);
    check("and each call it adds is handed to the supervisor", network_traps_are_notifications);
    check("bind is trapped in the network mode and allowed with no mode",
          built_answer(network, (unsigned short)network_length, __NR_bind) == SECCOMP_RET_USER_NOTIF
              && built_answer(none, (unsigned short)none_length, __NR_bind) == SECCOMP_RET_ALLOW);
    check("openat is trapped in the filesystem mode only",
          built_answer(filesystem, (unsigned short)filesystem_length, __NR_openat) == SECCOMP_RET_USER_NOTIF
              && built_answer(network, (unsigned short)network_length, __NR_openat) == SECCOMP_RET_ALLOW);

    struct sock_filter *kill_filters[] = {network, filesystem};
    unsigned short kill_lengths[] = {(unsigned short)network_length, (unsigned short)filesystem_length};
    bool kill_exact = true;
    for (size_t which = 0; which < 2; which++) {
        struct { uint64_t pid; uint32_t expected; } cases[] = {
            {1, SECCOMP_RET_ALLOW}, {2147483647ULL, SECCOMP_RET_ALLOW}, {0, SECCOMP_RET_USER_NOTIF},
            {0xFFFFFFFFULL, SECCOMP_RET_USER_NOTIF}, {0x80000000ULL, SECCOMP_RET_USER_NOTIF},
            {(uint64_t)-2, SECCOMP_RET_USER_NOTIF}, {0x100000001ULL, SECCOMP_RET_ALLOW},
            {0xFFFFFFFF00000000ULL, SECCOMP_RET_USER_NOTIF}, {0xFFFFFFFF00000005ULL, SECCOMP_RET_ALLOW},
        };
        for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
            kill_exact = kill_exact
                && run_captured_filter(kill_filters[which], kill_lengths[which], GUARD_NATIVE_AUDIT_ARCH, __NR_kill,
                                       cases[index].pid) == cases[index].expected;
        }
    }
    check("kill is trapped when its pid, read as the int the kernel reads, is zero or below, and only then", kill_exact);
    check("the calls after the kill block are still judged by their own number",
          built_answer(network, (unsigned short)network_length, __NR_bind) == SECCOMP_RET_USER_NOTIF
              && built_answer(network, (unsigned short)network_length, __NR_connect) == SECCOMP_RET_USER_NOTIF
              && built_answer(filesystem, (unsigned short)filesystem_length, __NR_openat) == SECCOMP_RET_USER_NOTIF
              && built_answer(none, (unsigned short)none_length, __NR_kill) == SECCOMP_RET_ALLOW
              && built_answer(none, (unsigned short)none_length, __NR_getpgid) == SECCOMP_RET_ALLOW);
    check("the mode without the observation traps leaves setsid and setpgid refused and traps nothing more",
          built_answer(none, (unsigned short)none_length, __NR_setsid) == SECCOMP_RET_USER_NOTIF
              && built_answer(none, (unsigned short)none_length, __NR_setpgid) == SECCOMP_RET_USER_NOTIF);

    bool disjoint = true;
    const int enforced[] = { __NR_socket, __NR_connect, __NR_listen, __NR_sendto, __NR_sendmsg, __NR_sendmmsg };
    for (size_t index = 0; index < REPORT_TRAPPED_CALL_COUNT; index++) {
        struct seccomp_data data;
        memset(&data, 0, sizeof(data));
        data.arch = GUARD_NATIVE_AUDIT_ARCH;
        data.nr = REPORT_TRAPPED_CALLS[index];
        disjoint = disjoint && !is_filter_refusal(&data);
        for (size_t other = 0; other < sizeof(enforced) / sizeof(enforced[0]); other++) {
            disjoint = disjoint && REPORT_TRAPPED_CALLS[index] != enforced[other];
        }
    }
    check("the observation traps name no call the guard enforces and none a filter refuses", disjoint);
    for (int mode = GUARD_REPORT_NONE; mode <= GUARD_REPORT_FILESYSTEM; mode++) {
        struct sock_filter program[GUARD_FILTER_MAXIMUM];
        size_t length = build_connect_filter(program, FAKE_BOOTSTRAP_DESCRIPTOR, (enum guard_report_mode)mode);
        check("in every mode a foreign ABI, the x32 bit, io_uring, setsid and setpgid are handed to the supervisor to refuse",
              run_captured_filter(program, (unsigned short)length, FOREIGN_AUDIT_ARCH, __NR_read, 0) == SECCOMP_RET_USER_NOTIF
                  && built_answer(program, (unsigned short)length, __NR_io_uring_setup) == SECCOMP_RET_USER_NOTIF
                  && built_answer(program, (unsigned short)length, __NR_io_uring_enter) == SECCOMP_RET_USER_NOTIF
                  && built_answer(program, (unsigned short)length, __NR_io_uring_register) == SECCOMP_RET_USER_NOTIF
                  && built_answer(program, (unsigned short)length, __NR_setsid) == SECCOMP_RET_USER_NOTIF
                  && built_answer(program, (unsigned short)length, __NR_setpgid) == SECCOMP_RET_USER_NOTIF
#ifdef __X32_SYSCALL_BIT
                  && built_answer(program, (unsigned short)length, __X32_SYSCALL_BIT | __NR_read) == SECCOMP_RET_USER_NOTIF
#endif
          );
    }
}

/* Runs main with the reporter's options and the answers the preflight should give, and returns the
 * text it wrote to standard error. */
static const char *run_main_reporting(char *const argv[]) {
    capture_stderr_begin();
    (void)run_main(argv);
    return capture_stderr_end();
}

static void test_report_modes_in_main(void) {
    char *network_argv[] = { "guard", "--landlock-bin", "/x/enforcer", "--", "cmd", NULL };
    char *filesystem_argv[] = { "guard", "--landlock-bin", "/x/enforcer", "--report-filesystem", "--", "cmd", NULL };
    char *plain_argv[] = { "guard", "--", "cmd", NULL };
    struct sock_filter none[GUARD_FILTER_MAXIMUM];
    size_t none_length = build_connect_filter(none, FAKE_BOOTSTRAP_DESCRIPTOR, GUARD_REPORT_NONE);

    reset_behaviour();
    bx->fork_result = 0;
    bx->execvp_returns = 1;
    (void)run_main_reporting(plain_argv);
    check("a guard that was not told the enforcer asks nothing of the kernel and keeps its old filter",
          bx->preflight_calls == 0 && bx->installed_filter_length == none_length);

    reset_behaviour();
    bx->fork_result = 0;
    bx->execvp_returns = 1;
    (void)run_main_reporting(network_argv);
    check("told the enforcer, it reports bind ports and answers the group calls",
          bx->installed_filter_length == none_length + group_trap_length() + 2 * REPORT_NETWORK_TRAPPED_CALL_COUNT);

    reset_behaviour();
    bx->fork_result = 0;
    bx->execvp_returns = 1;
    (void)run_main_reporting(filesystem_argv);
    check("and with --report-filesystem the filesystem calls as well",
          bx->installed_filter_length == none_length + group_trap_length() + 2 * REPORT_TRAPPED_CALL_COUNT);

    reset_behaviour();
    bx->fork_result = 0;
    bx->execvp_returns = 1;
    bx->landlock_version = -1;
    const char *out = run_main_reporting(filesystem_argv);
    check("a kernel without Landlock keeps the old filter and says what goes unreported",
          bx->installed_filter_length == none_length
              && strstr(out, "Phobos: filesystem denials and bind ports are not reported in this run, "
                             "because this kernel has no Landlock.\n") != NULL);

    reset_behaviour();
    bx->fork_result = 0;
    bx->execvp_returns = 1;
    bx->continue_supported_answer = 0;
    out = run_main_reporting(network_argv);
    check("a kernel that cannot continue a supervised call keeps the old filter, and the notice says bind ports only",
          bx->installed_filter_length == none_length
              && strstr(out, "Phobos: bind ports are not reported in this run, because this kernel cannot "
                             "continue a supervised call.\n") != NULL);
}

/* The decision itself, driven in this process, where its notices and its three answers are counted. */
static void test_report_mode_decision(void) {
    struct guard_options options;
    memset(&options, 0, sizeof(options));
    reset_behaviour();
    check("with no enforcer named the decision is none and asks the kernel nothing",
          decide_report_mode(&options, FAKE_LANDLOCK_VERSION) == GUARD_REPORT_NONE && bx->preflight_calls == 0);
    options.landlock_bin = "/x/enforcer";
    capture_stderr_begin();
    enum guard_report_mode without_landlock = decide_report_mode(&options, -1);
    enum guard_report_mode version_zero = decide_report_mode(&options, 0);
    const char *out = capture_stderr_end();
    check("a kernel with no Landlock, or none to speak of, decides none and says bind ports are lost",
          without_landlock == GUARD_REPORT_NONE && version_zero == GUARD_REPORT_NONE
              && strstr(out, "Phobos: bind ports are not reported in this run, because this kernel has no Landlock.\n")
                     != NULL);
    bx->continue_supported_answer = 0;
    options.report_filesystem = true;
    capture_stderr_begin();
    enum guard_report_mode cannot_continue = decide_report_mode(&options, FAKE_LANDLOCK_VERSION);
    out = capture_stderr_end();
    check("a kernel that cannot continue a call decides none and says the filesystem denials are lost too",
          cannot_continue == GUARD_REPORT_NONE
              && strstr(out, "Phobos: filesystem denials and bind ports are not reported in this run, because this "
                             "kernel cannot continue a supervised call.\n") != NULL);
    bx->continue_supported_answer = 1;
    enum guard_report_mode with_filesystem = decide_report_mode(&options, FAKE_LANDLOCK_VERSION);
    options.report_filesystem = false;
    enum guard_report_mode network_only = decide_report_mode(&options, FAKE_LANDLOCK_VERSION);
    check("otherwise it is the filesystem mode with --report-filesystem and the network mode without",
          with_filesystem == GUARD_REPORT_FILESYSTEM && network_only == GUARD_REPORT_NETWORK);
}

static void test_refusals_and_attribution_in_main(void) {
    char *with_lock[] = { "guard", "--group-lock-above", "--", "cmd", NULL };
    char *without_flag[] = { "guard", "--", "cmd", NULL };
    char *with_groups[] = { "guard", "--landlock-bin", "/x/enforcer", "--group-lock-above", "--", "cmd", NULL };

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->group_lock_answer = 1;
    bx->supervise_services = 1;
    bx->notif_recv_nr = __NR_setsid;
    const char *out = run_main_reporting(with_groups);
    check("with the observation traps, and so the groups, setsid is answered from the ledger: no refusal, no line",
          !holds_line(out, "leave the Session") && bx->last_answer_error == -EPERM && bx->last_answer_flags == 0);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->group_lock_answer = 1;
    bx->supervise_services = 1;
    bx->notif_recv_nr = __NR_setsid;
    out = run_main_reporting(with_lock);
    check("without the observation traps setsid is refused as before, while the group lock is above and was found: one line, the timeout layer",
          holds_line(out, "leave the Session")
              && strstr(out, "Phobos blocked 1 action of the program, 0 in the filesystem layer, 0 in the network "
                             "layer and 1 in the timeout layer; 1 was shown above, 0 repeats and 0 beyond the limit "
                             "of 100 lines were not. (PHB-EDENY)\n") != NULL
              && bx->last_answer_error == -EACCES && bx->last_answer_flags == 0);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->group_lock_answer = 1;
    bx->supervise_services = 1;
    bx->notif_recv_nr = __NR_setsid;
    out = run_main_reporting(without_flag);
    check("the same without the flag from the layers counts for the network layer, whatever the probe found",
          strstr(out, "0 in the filesystem layer, 1 in the network layer and 0 in the timeout layer") != NULL);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->group_lock_answer = 0;
    bx->supervise_services = 1;
    bx->notif_recv_nr = __NR_setpgid;
    out = run_main_reporting(with_lock);
    check("and with the flag but no signature found it counts for the network layer too",
          holds_line(out, "leave the Process Group")
              && strstr(out, "0 in the filesystem layer, 1 in the network layer and 0 in the timeout layer") != NULL);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->group_lock_answer = 1;
    bx->supervise_services = 1;
    bx->notif_recv_nr = __NR_io_uring_setup;
    out = run_main_reporting(with_lock);
    check("io_uring is the network layer's even with the group lock above",
          holds_line(out, "use the Kernel Interface io_uring")
              && strstr(out, "0 in the filesystem layer, 1 in the network layer and 0 in the timeout layer") != NULL);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->group_lock_answer = 1;
    bx->supervise_services = 1;
    bx->notif_recv_nr = __NR_read;
    bx->notif_recv_arch = AUDIT_ARCH_I386;
    out = run_main_reporting(with_lock);
    char i386_line[96];
    snprintf(i386_line, sizeof(i386_line), "use the Kernel Interface i386 system call %d", __NR_read);
    check("a call through the i386 ABI is refused and counted for the timeout layer",
          holds_line(out, i386_line)
              && strstr(out, "0 in the filesystem layer, 0 in the network layer and 1 in the timeout layer") != NULL);

    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    bx->supervise_services = 1;
    bx->notif_recv_nr = __NR_getpid;
    out = run_main_reporting(without_flag);
    check("a run that blocked nothing the guard reports prints no summary", strstr(out, "Phobos Security Summary") == NULL);
}

static void test_broker_pipe_in_main(void) {
    int pipe_ends[2];
    char descriptor_text[16];
    reset_behaviour();
    check("a pipe can be made for the main case", pipe2(pipe_ends, O_NONBLOCK) == 0);
    snprintf(descriptor_text, sizeof(descriptor_text), "%d", pipe_ends[0]);
    char *argv[] = { "guard", "--broker-log-fd", descriptor_text, "--", "cmd", NULL };
    const char line[] = "PHB-BROKER refuse PR 6578616D706C652E6F7267 93.184.216.34 443 -\n";
    check("a broker line is written", write(pipe_ends[1], line, strlen(line)) > 0);
    bx->fork_result = FAKE_CHILD_PID;
    bx->broker_revents = POLLIN;
    const char *out = run_main_reporting(argv);
    check("the guard reads the broker's pipe beside the notifications and reports the refusal",
          holds_line(out, "connect to the Host 'example.org' on Port 443")
              && strstr(out, "0 in the filesystem layer, 1 in the network layer") != NULL);

    reset_behaviour();
    check("a broker line for the final drain is written", write(pipe_ends[1], line, strlen(line)) > 0);
    bx->fork_result = FAKE_CHILD_PID;
    out = run_main_reporting(argv);
    check("a line that arrives as the command ends is still read once supervision is over",
          holds_line(out, "connect to the Host 'example.org' on Port 443"));

    reset_behaviour();
    check("a broker line for the failing pipe is written", write(pipe_ends[1], line, strlen(line)) > 0);
    bx->fork_result = FAKE_CHILD_PID;
    bx->broker_revents = POLLERR;
    out = run_main_reporting(argv);
    check("a pipe that fails is let go of and is not read again", count_report_lines(out) == 0);

    int null_device = open("/dev/null", O_RDONLY);
    snprintf(descriptor_text, sizeof(descriptor_text), "%d", null_device);
    reset_behaviour();
    bx->fork_result = FAKE_CHILD_PID;
    char *bad_argv[] = { "guard", "--broker-log-fd", descriptor_text, "--", "cmd", NULL };
    capture_stderr_begin();
    int code = run_main(bad_argv);
    out = capture_stderr_end();
    check("a broker log descriptor that is not a pipe refuses the run rather than lose the refusals",
          code == EXIT_CODE_SETUP_ERROR && strstr(out, "is not an open pipe this guard can read") != NULL);
    close(null_device);
    close(pipe_ends[0]);
    close(pipe_ends[1]);
}

/* Points the next notification at a refused stream connect to 127.0.0.1:port on a recorded socket. */
static void arrange_refused_connect(uint16_t port, uint8_t kind) {
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = port;
    bx->notif_recv_target_fd = 6;
    bx->process_vm_readv_result = 1;
    bx->readlink_inode = TRACKED_STREAM_INODE;
    record_socket_type(TRACKED_STREAM_INODE, kind);
    remember_rule("127.0.0.2", "443", false);
}

static void test_guard_refusals_are_reported(void) {
    reset_behaviour();
    arrange_refused_connect(443, FD_TYPE_STREAM);
    capture_stderr_begin();
    service_once();
    const char *out = capture_stderr_end();
    check("a refused stream connect keeps its EACCES and prints one line",
          bx->last_answer_error == -EACCES && holds_line(out, "connect to the Endpoint 127.0.0.1:443 over TCP"));

    reset_behaviour();
    arrange_refused_connect(443, FD_TYPE_DGRAM);
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a refused datagram connect is a send to the endpoint over UDP",
          bx->last_answer_error == -EACCES && holds_line(out, "send to the Endpoint 127.0.0.1:443 over UDP"));

    reset_behaviour();
    arrange_refused_connect(443, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "443", false);
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("an allowed connect keeps its result and prints nothing",
          bx->last_answer_error == 0 && count_report_lines(out) == 0);

    reset_behaviour();
    bx->notif_recv_family = AF_UNIX;
    bx->process_vm_readv_result = 1;
    bx->in_domain = 1;
    strcpy(bx->unix_path, "/run/dev.sock");
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a connect to a UNIX socket path by a task of the domain is refused and names the socket file",
          bx->last_answer_error == -EACCES && holds_line(out, "connect to the Socket File '/run/dev.sock'"));

    reset_behaviour();
    bx->notif_recv_family = AF_UNIX;
    bx->process_vm_readv_result = 1;
    strcpy(bx->unix_path, "/var/run/nscd/socket");
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("the same connect by a helper beside the domain, a layer's shell asking the name service cache, is refused "
          "all the same and worded for nobody",
          bx->last_answer_error == -EACCES && count_report_lines(out) == 0);

    reset_behaviour();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_RAW;
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a raw socket is refused and named", bx->last_answer_error == -EACCES
              && holds_line(out, "open the Socket Type raw (AF_INET, SOCK_RAW)"));

    reset_behaviour();
    arrange_listen(HELD_UNBOUND_INODE);
    hold_socket(HELD_UNBOUND_INODE, HELD_DESCRIPTOR);
    bx->getsockname_family = AF_INET;
    bx->getsockname_port = 0;
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a listen on a socket bound to no port is refused and named",
          bx->last_answer_error == -EACCES && holds_line(out, "listen on the Port chosen by the kernel over TCP"));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 9999);
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a datagram to a destination the list does not name is refused and named",
          bx->last_answer_error == -EACCES && holds_line(out, "send to the Endpoint 127.0.0.1:9999 over UDP"));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->getsockname_port = 0;
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a datagram on a socket bound to no port is refused, naming the destination",
          bx->last_answer_error == -EACCES && holds_line(out, "send to the Endpoint 127.0.0.1:53 over UDP"));

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_recv_family = 0;
    bx->getsockname_port = 0;
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("and one that names no destination is refused without a line, there being nothing to name",
          bx->last_answer_error == -EACCES && count_report_lines(out) == 0);

    reset_behaviour();
    arrange_held_datagram(__NR_connect);
    bx->notif_recv_family = AF_INET;
    bx->notif_recv_port = 53;
    bx->getsockname_port = 0;
    remember_rule("127.0.0.1", "53", true);
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a datagram connect on a socket bound to no port is refused, naming the destination",
          bx->last_answer_error == -EACCES && holds_line(out, "send to the Endpoint 127.0.0.1:53 over UDP"));
}

static void test_guard_refusals_that_stay_quiet(void) {
    reset_behaviour();
    bx->notif_recv_family = AF_INET;
    bx->process_vm_readv_result = -1;
    capture_stderr_begin();
    service_once();
    const char *out = capture_stderr_end();
    check("an address that cannot be read is refused without a line, it names no object",
          bx->last_answer_error == -EACCES && count_report_lines(out) == 0);

    reset_behaviour();
    arrange_refused_connect(443, FD_TYPE_UNKNOWN);
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a connect on a socket the guard never saw is refused without a line",
          bx->last_answer_error == -EACCES && count_report_lines(out) == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->notif_send_flags = MSG_FASTOPEN;
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a send with MSG_FASTOPEN keeps its EACCES and prints no line, no destination was judged",
          bx->last_answer_error == -EACCES && count_report_lines(out) == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendmsg, 53);
    bx->message_control = 1;
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a send with ancillary data is refused without a line",
          bx->last_answer_error == -EACCES && count_report_lines(out) == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->readlink_kind = READLINK_PIPE;
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("a send on a descriptor that is no socket is refused without a line",
          bx->last_answer_error == -EACCES && count_report_lines(out) == 0);

    reset_behaviour();
    arrange_datagram_send(__NR_sendto, 53);
    bx->sendto_result = -1;
    bx->sendto_errno = ECONNREFUSED;
    capture_stderr_begin();
    service_once();
    out = capture_stderr_end();
    check("an onward error, the destination's own answer, is passed on without a line",
          bx->last_answer_error == -ECONNREFUSED && count_report_lines(out) == 0);
}

static void test_supervisor_answers_the_three_kinds_of_trap(void) {
    reset_behaviour();
    bx->notif_recv_nr = __NR_openat;
    service_once();
    check("an observation trap is answered with CONTINUE, error 0 and value 0, and nothing else",
          bx->answers == 1 && bx->last_answer_flags == SECCOMP_USER_NOTIF_FLAG_CONTINUE
              && bx->last_answer_error == 0 && bx->last_answer_val == 0);
    reset_behaviour();
    bx->notif_recv_nr = __NR_bind;
    service_once();
    check("so is a bind", bx->answers == 1 && bx->last_answer_flags == SECCOMP_USER_NOTIF_FLAG_CONTINUE);
    reset_behaviour();
    bx->notif_recv_nr = REPORT_NETWORK_TRAPPED_CALLS[1];
    service_once();
    check("and the arming call", bx->answers == 1 && bx->last_answer_flags == SECCOMP_USER_NOTIF_FLAG_CONTINUE);

    bool every_refusal_is_eacces_and_never_continued = true;
    const int refused[] = { __NR_io_uring_setup, __NR_io_uring_enter, __NR_io_uring_register, __NR_setsid, __NR_setpgid };
    for (size_t index = 0; index < sizeof(refused) / sizeof(refused[0]); index++) {
        reset_behaviour();
        bx->notif_recv_nr = refused[index];
        service_once();
        every_refusal_is_eacces_and_never_continued = every_refusal_is_eacces_and_never_continued
            && bx->answers == 1 && bx->last_answer_error == -EACCES && bx->last_answer_val == 0
            && bx->last_answer_flags == 0;
    }
    check("every call the filter refuses outright is answered with exactly EACCES, and never continued",
          every_refusal_is_eacces_and_never_continued);

    reset_behaviour();
    bx->notif_recv_nr = __NR_connect;
    arrange_refused_connect(443, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "443", false);
    service_once();
    check("the same connect under the native ABI is allowed: the foreign case below has nothing but its ABI to be refused for",
          bx->last_answer_error == 0 && bx->connect_calls == 1);

    reset_behaviour();
    bx->notif_recv_nr = __NR_connect;
    bx->notif_recv_arch = FOREIGN_AUDIT_ARCH;
    arrange_refused_connect(443, FD_TYPE_STREAM);
    remember_rule("127.0.0.1", "443", false);
    service_once();
    check("a foreign-ABI call whose number equals an allowed connect is refused and never reaches the connect path",
          bx->answers == 1 && bx->last_answer_error == -EACCES && bx->last_answer_flags == 0
          && bx->connect_calls == 0 && bx->addfd_calls == 0);

    reset_behaviour();
    record_socket_type(CREATED_TCP_INODE, FD_TYPE_STREAM);
    record_socket_type(CREATED_UDP_INODE, FD_TYPE_DGRAM);
    bx->readlink_inode = CREATED_TCP_INODE;
    check("the transport of a bind is the type the guard recorded: stream", tracked_socket_type(FAKE_COMMAND_PID, 6) == SOCK_STREAM);
    bx->readlink_inode = CREATED_UDP_INODE;
    check("datagram", tracked_socket_type(FAKE_COMMAND_PID, 6) == SOCK_DGRAM);
    bx->readlink_inode = NEVER_HELD_INODE;
    check("and unknown for a socket it never saw", tracked_socket_type(FAKE_COMMAND_PID, 6) == -1);
}

/* ------------------------------------------------------------ the local sockets */

/* What run_socket_filter answers for an instruction this program never uses, so a case fails. */
static constexpr uint32_t UNKNOWN_FILTER_INSTRUCTION = 0xdeadbeef;
/* The ifindex of an interface that is not loopback, as eth0 is. */
static constexpr uint32_t OTHER_INTERFACE = 2;
/* The length of the longest network header the cases build, IPv6's. */
static constexpr size_t IPV6_HEADER_LENGTH = 40;

/* A network header as the receive filter reads it, its source address in place, and the interface
 * it arrived on. */
struct test_packet {
    uint8_t header[IPV6_HEADER_LENGTH];
    uint32_t ifindex;
};

/* A header from this source, IPv4 or IPv6 by how the text reads, arriving on this interface. A
 * version other than 4 or 6 can be put in by a case afterwards. */
static struct test_packet packet_from(const char *source, uint32_t ifindex) {
    struct test_packet packet;
    memset(&packet, 0, sizeof(packet));
    packet.ifindex = ifindex;
    struct in_addr v4;
    if (inet_pton(AF_INET, source, &v4) == 1) {
        packet.header[0] = 0x45;
        memcpy(&packet.header[12], &v4, sizeof(v4));
    } else {
        packet.header[0] = 0x60;
        inet_pton(AF_INET6, source, &packet.header[8]);
    }
    return packet;
}

/* Runs a socket filter over a packet the way the kernel runs one on a datagram it received: a load
 * below SKF_NET_OFF's range reads the network header, SKF_AD_IFINDEX the interface, and the scratch
 * slots M[] hold what the program stores. Answers what it returns. */
static uint32_t run_socket_filter(const struct sock_filter *program, size_t length,
                                  const struct test_packet *packet) {
    uint32_t accumulator = 0;
    uint32_t scratch[BPF_MEMWORDS];
    memset(scratch, 0, sizeof(scratch));
    for (size_t at = 0; at < length; at++) {
        const struct sock_filter *instruction = &program[at];
        int32_t offset = (int32_t)instruction->k - SKF_NET_OFF;
        switch (instruction->code) {
        case BPF_LD | BPF_B | BPF_ABS:
            accumulator = packet->header[offset];
            break;
        case BPF_LD | BPF_W | BPF_ABS:
            if (instruction->k == (uint32_t)(SKF_AD_OFF + SKF_AD_IFINDEX)) {
                accumulator = packet->ifindex;
            } else {
                uint32_t word;
                memcpy(&word, &packet->header[offset], sizeof(word));
                accumulator = ntohl(word);
            }
            break;
        case BPF_ALU | BPF_RSH | BPF_K:
            accumulator >>= instruction->k;
            break;
        case BPF_ALU | BPF_AND | BPF_K:
            accumulator &= instruction->k;
            break;
        case BPF_ST:
            scratch[instruction->k] = accumulator;
            break;
        case BPF_LD | BPF_MEM:
            accumulator = scratch[instruction->k];
            break;
        case BPF_JMP | BPF_JEQ | BPF_K:
            at += accumulator == instruction->k ? instruction->jt : instruction->jf;
            break;
        case BPF_JMP | BPF_JA:
            at += instruction->k;
            break;
        case BPF_RET | BPF_K:
            return instruction->k;
        default:
            return UNKNOWN_FILTER_INSTRUCTION;
        }
    }
    return UNKNOWN_FILTER_INSTRUCTION;
}

static struct sock_filter test_program[RECEIVE_FILTER_MAXIMUM];
static size_t test_program_length = 0;

/* Builds the program for the rules the table holds now, with loopback at FAKE_LOOPBACK_INDEX. */
static void build_test_program(void) {
    test_program_length = build_receive_filter(test_program, FAKE_LOOPBACK_INDEX);
}

/* Whether the program last built takes a datagram from this source on this interface whole. */
static bool takes(const char *source, uint32_t ifindex) {
    struct test_packet packet = packet_from(source, ifindex);
    return run_socket_filter(test_program, test_program_length, &packet) == 0xffffffff;
}

/* Whether it drops it. */
static bool drops(const char *source, uint32_t ifindex) {
    struct test_packet packet = packet_from(source, ifindex);
    return run_socket_filter(test_program, test_program_length, &packet) == 0;
}

/* Whether, under one UDP rule naming this host, a loopback source arriving anywhere but on the
 * loopback interface is still dropped and one arriving on it still taken. */
static bool loopback_gate_holds_under(const char *host) {
    connect_rules_reset_for_tests();
    remember_rule(host, "*", true);
    build_test_program();
    return drops("127.0.0.1", OTHER_INTERFACE) && drops("127.255.0.9", OTHER_INTERFACE)
           && drops("::1", OTHER_INTERFACE) && drops("::ffff:127.0.0.1", OTHER_INTERFACE)
           && takes("127.0.0.1", FAKE_LOOPBACK_INDEX) && takes("::1", FAKE_LOOPBACK_INDEX);
}

static void test_receive_filter_program(void) {
    reset_behaviour();
    build_test_program();
    check("with no rule a datagram socket still needs the filter, for loopback alone",
          needs_receive_filter() && test_program_length > 0);
    check("a loopback source is taken whole on the loopback interface, IPv4, IPv6 and mapped",
          takes("127.0.0.1", FAKE_LOOPBACK_INDEX) && takes("127.8.9.10", FAKE_LOOPBACK_INDEX)
              && takes("::1", FAKE_LOOPBACK_INDEX) && takes("::ffff:127.0.0.1", FAKE_LOOPBACK_INDEX));
    check("and dropped on any other interface, where only a route_localnet host would let it arrive",
          drops("127.0.0.1", OTHER_INTERFACE) && drops("::1", OTHER_INTERFACE)
              && drops("::ffff:127.0.0.1", OTHER_INTERFACE));
    check("a source no rule names is dropped, on loopback too, so the host's own other address is not local",
          drops("10.0.0.1", FAKE_LOOPBACK_INDEX) && drops("10.0.0.1", OTHER_INTERFACE)
              && drops("2001:db8::1", OTHER_INTERFACE) && drops("::2", FAKE_LOOPBACK_INDEX)
              && drops("::ffff:10.0.0.1", FAKE_LOOPBACK_INDEX));
    struct test_packet unknown_version = packet_from("127.0.0.1", FAKE_LOOPBACK_INDEX);
    unknown_version.header[0] = 0x55;
    check("a header of another version is dropped",
          run_socket_filter(test_program, test_program_length, &unknown_version) == 0);

    reset_behaviour();
    remember_rule("192.0.2.7", "53", true);
    build_test_program();
    check("a UDP rule naming an address lets its answers in on any interface, and only its",
          takes("192.0.2.7", OTHER_INTERFACE) && drops("192.0.2.8", OTHER_INTERFACE)
              && drops("127.0.0.1", OTHER_INTERFACE));

    reset_behaviour();
    remember_rule("192.0.2.7", "53", false);
    build_test_program();
    check("a TCP rule lets no datagram in", drops("192.0.2.7", OTHER_INTERFACE));

    reset_behaviour();
    remember_rule("198.51.100.0/23", "*", true);
    build_test_program();
    check("an IPv4 range is compared under its mask",
          takes("198.51.100.5", OTHER_INTERFACE) && takes("198.51.101.250", OTHER_INTERFACE)
              && drops("198.51.102.5", OTHER_INTERFACE) && drops("198.51.99.5", OTHER_INTERFACE));

    reset_behaviour();
    remember_rule("2001:db8::/33", "*", true);
    remember_rule("2001:db8:ffff::5", "*", true);
    build_test_program();
    check("an IPv6 range is compared under a mask that ends inside a word, and an IPv6 address exactly",
          takes("2001:db8:7fff::1", OTHER_INTERFACE) && drops("2001:db8:8000::1", OTHER_INTERFACE)
              && takes("2001:db8:ffff::5", OTHER_INTERFACE) && drops("2001:db8:ffff::6", OTHER_INTERFACE));

    reset_behaviour();
    remember_rule("::ffff:192.0.2.9", "*", true);
    remember_rule("::ffff:203.0.113.0/120", "*", true);
    build_test_program();
    check("an IPv4-mapped address or range lets the IPv4 source it stands for in",
          takes("192.0.2.9", OTHER_INTERFACE) && takes("203.0.113.77", OTHER_INTERFACE)
              && drops("203.0.114.1", OTHER_INTERFACE) && drops("192.0.2.10", OTHER_INTERFACE));

    reset_behaviour();
    remember_rule("::/80", "*", true);
    build_test_program();
    check("an IPv6 range that holds every mapped address lets every IPv4 source in, loopback still excepted",
          takes("10.0.0.1", OTHER_INTERFACE) && takes("::5", OTHER_INTERFACE)
              && drops("2001:db8::1", OTHER_INTERFACE) && drops("127.0.0.1", OTHER_INTERFACE));

    reset_behaviour();
    remember_rule("localhost", "53", true);
    build_test_program();
    check("localhost adds nothing beyond what the interface check admits",
          needs_receive_filter() && takes("127.0.0.1", FAKE_LOOPBACK_INDEX) && drops("127.0.0.1", OTHER_INTERFACE));

    check("no rule readmits a loopback source the interface check refused: a literal, a mapped literal, "
          "the loopback range, a range spanning it, and a wide IPv6 range",
          loopback_gate_holds_under("127.0.0.1") && loopback_gate_holds_under("::ffff:127.0.0.1")
              && loopback_gate_holds_under("127.0.0.0/8") && loopback_gate_holds_under("0.0.0.0/1")
              && loopback_gate_holds_under("::1") && loopback_gate_holds_under("::/80"));

    reset_behaviour();
    remember_rule("*", "53", true);
    check("a UDP rule with a wildcard host allows an answer from anywhere, so no filter is built",
          !needs_receive_filter() && build_receive_filter(test_program, FAKE_LOOPBACK_INDEX) == 0);
    reset_behaviour();
    remember_rule("dns.example.test", "53", true);
    check("and so does a UDP rule naming a host the guard was not given resolved",
          !needs_receive_filter());
    reset_behaviour();
    remember_rule("dns.example.test", "443", false);
    check("a TCP rule naming such a host does not", needs_receive_filter());

    reset_behaviour();
    char host[64];
    for (unsigned int index = 0; index < MAXIMUM_RULES; index++) {
        snprintf(host, sizeof(host), "2001:db8:%x::/127", index);
        remember_rule(host, "*", true);
    }
    build_test_program();
    check("a full table of the longest rules fits the kernel's limit, and its last rule is reached past the long jumps",
          connect_rules_count_for_tests() == MAXIMUM_RULES && test_program_length <= RECEIVE_FILTER_MAXIMUM
              && takes("2001:db8:0::1", OTHER_INTERFACE) && takes("2001:db8:ff::1", OTHER_INTERFACE)
              && drops("2001:db8:ff::2", OTHER_INTERFACE) && takes("127.0.0.1", FAKE_LOOPBACK_INDEX));
}

static void test_receive_filter_start(void) {
    reset_behaviour();
    remember_rule("*", "53", true);
    check("a run whose rules need no filter starts without one", configure_receive_filter());
    check("and attaches nothing to a datagram socket", attach_receive_filter(HELD_DATAGRAM_DESCRIPTOR) && bx->attach_calls == 0);

    reset_behaviour();
    check("a run whose rules need one probes an IPv4 and an IPv6 socket, attaching and locking it on each",
          configure_receive_filter() && bx->attach_calls == 2 && bx->lock_calls == 2);
    build_test_program();
    check("and then attaches and locks that very program on a datagram socket",
          attach_receive_filter(HELD_DATAGRAM_DESCRIPTOR) && bx->attach_calls == 3 && bx->lock_calls == 3
              && bx->last_attached_length == test_program_length);
    bx->setsockopt_fail_level = SOL_SOCKET;
    bx->setsockopt_fail_name = SO_ATTACH_FILTER;
    bx->setsockopt_errno = ENOMEM;
    set_verbose(true);
    capture_stderr_begin();
    bool attached = attach_receive_filter(HELD_DATAGRAM_DESCRIPTOR);
    capture_stderr_end();
    set_verbose(false);
    check("a socket the program cannot be attached to is answered false", !attached);

    reset_behaviour();
    bx->socket_fail_family = AF_INET6;
    bx->socket_fail_errno = EAFNOSUPPORT;
    check("a kernel without IPv6 is probed on IPv4 alone", configure_receive_filter() && bx->attach_calls == 1);

    reset_behaviour();
    bx->socket_fail_family = AF_INET;
    bx->socket_fail_errno = EMFILE;
    capture_stderr_begin();
    bool started = configure_receive_filter();
    const char *out = capture_stderr_end();
    check("a probe socket that cannot be opened for another reason refuses the run",
          !started && strstr(out, "cannot be opened") != NULL);

    reset_behaviour();
    bx->socket_fail_family = AF_INET6;
    bx->socket_fail_errno = EPERM;
    capture_stderr_begin();
    started = configure_receive_filter();
    out = capture_stderr_end();
    check("and one refused with EPERM is never read as a kernel that refuses socket filters",
          !started && strstr(out, "cannot be opened") != NULL && strstr(out, "are not filtered") == NULL);

    reset_behaviour();
    bx->loopback_index = 0;
    capture_stderr_begin();
    started = configure_receive_filter();
    out = capture_stderr_end();
    check("a namespace without a loopback interface refuses the run", !started && strstr(out, "no loopback interface") != NULL);

    reset_behaviour();
    bx->setsockopt_fail_level = SOL_SOCKET;
    bx->setsockopt_fail_name = SO_ATTACH_FILTER;
    bx->setsockopt_errno = EPERM;
    capture_stderr_begin();
    started = configure_receive_filter();
    out = capture_stderr_end();
    check("a kernel that refuses socket filters on datagram sockets leaves the run unfiltered and says so",
          started && strstr(out, "datagram sockets are not filtered by their source in this run") != NULL);
    check("and then hands datagram sockets out without a filter",
          attach_receive_filter(HELD_DATAGRAM_DESCRIPTOR) && bx->attach_calls == 1);

    reset_behaviour();
    bx->setsockopt_fail_level = SOL_SOCKET;
    bx->setsockopt_fail_name = SO_LOCK_FILTER;
    bx->setsockopt_errno = ENOPROTOOPT;
    capture_stderr_begin();
    started = configure_receive_filter();
    capture_stderr_end();
    check("so does one that will not lock it", started && attach_receive_filter(HELD_DATAGRAM_DESCRIPTOR));

    reset_behaviour();
    bx->setsockopt_fail_level = SOL_SOCKET;
    bx->setsockopt_fail_name = SO_ATTACH_FILTER;
    bx->setsockopt_errno = EINVAL;
    capture_stderr_begin();
    started = configure_receive_filter();
    out = capture_stderr_end();
    check("a program the kernel rejects refuses the run rather than leave it unfiltered",
          !started && strstr(out, "cannot be attached") != NULL);

    reset_behaviour();
    receive_filter_set_for_tests(RECEIVE_FILTER_UNDECIDED);
    set_verbose(true);
    capture_stderr_begin();
    attached = attach_receive_filter(HELD_DATAGRAM_DESCRIPTOR);
    capture_stderr_end();
    set_verbose(false);
    check("before start-up decided, no datagram socket is handed out", !attached && bx->attach_calls == 0);

    reset_behaviour();
    bx->loopback_index = 0;
    capture_stderr_begin();
    int status = run_main((char *[]){ "guard", "--", "cmd", NULL });
    capture_stderr_end();
    check("a guard whose receive filter cannot be decided does not start the command", status == EXIT_CODE_SETUP_ERROR);
}

/* Points the next notification at a socket() of an INET datagram socket, in a run whose rules need
 * the receive filter and whose start-up attached it to its probes. */
static void arrange_filtered_datagram_socket(void) {
    reset_behaviour();
    (void)configure_receive_filter();
    bx->notif_recv_nr = __NR_socket;
    bx->notif_socket_domain = AF_INET;
    bx->notif_socket_type = SOCK_DGRAM;
    bx->readlink_inode = CREATED_UDP_INODE;
}

static void test_datagram_socket_filtered(void) {
    arrange_filtered_datagram_socket();
    service_once();
    check("a datagram socket carries the locked receive filter before the command holds it",
          bx->answers == 1 && bx->last_answer_val == FAKE_ADDFD_DESCRIPTOR && bx->attach_calls == 3
              && bx->lock_calls == 3 && held_socket_descriptor(CREATED_UDP_INODE) == FAKE_OUTWARD_SOCKET_DESCRIPTOR);

    arrange_filtered_datagram_socket();
    bx->setsockopt_fail_at = 5;
    bx->setsockopt_errno = ENOMEM;
    capture_stderr_begin();
    service_once();
    const char *out = capture_stderr_end();
    check("one the filter cannot be attached to is refused, never handed out, and named",
          answered_not_continued() && bx->last_answer_error == -EACCES && bx->addfd_calls == 0
              && held_sockets_count_for_tests() == 0 && holds_line(out, "open the Socket Type unfiltered (AF_INET, SOCK_DGRAM)"));

    arrange_filtered_datagram_socket();
    bx->notif_socket_type = SOCK_STREAM;
    bx->readlink_inode = CREATED_TCP_INODE;
    service_once();
    check("a stream socket carries no receive filter", bx->answers == 1 && bx->attach_calls == 2);
}

/* A held socket of this family and port, and the next notification pointed at its listen(). */
static void arrange_pinned_listen(int family, uint16_t port) {
    reset_behaviour();
    hold_socket(HELD_BOUND_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_BOUND_INODE);
    bx->getsockname_family = family;
    bx->getsockname_port = port;
    configure_ephemeral_listen(true);
}

/* Whether the listen was refused because the socket could not be pinned, and named so. */
static bool refused_unpinned(const char *out) {
    return answered_not_continued() && bx->last_answer_error == -EACCES && bx->listen_calls == 0
           && holds_line(out, "listen outside the Loopback Interface");
}

/* Services the listen arranged, with standard error captured, and answers what it printed. */
static const char *service_pinned_listen(void) {
    capture_stderr_begin();
    service_once();
    return capture_stderr_end();
}

static void test_listen_pinned_to_loopback(void) {
    arrange_pinned_listen(AF_INET, FAKE_BOUND_PORT);
    service_once();
    check("a socket bound to a port is pinned to the loopback device, then listens",
          answered_not_continued() && bx->last_answer_error == 0 && bx->listen_calls == 1
              && strcmp(bx->last_device_set, "lo") == 0 && bx->bind_calls == 0);

    arrange_pinned_listen(AF_INET, 0);
    service_once();
    check("a socket with no port is bound by the guard to a port the kernel picks, with the no-port option cleared, then pinned",
          bx->last_answer_error == 0 && bx->listen_calls == 1 && bx->bind_calls == 1 && bx->no_port_cleared == 1
              && bx->last_bind_family == AF_INET && strcmp(bx->last_device_set, "lo") == 0);

    arrange_pinned_listen(AF_INET6, 0);
    bx->getsockname_scope_id = 7;
    service_once();
    check("an IPv6 socket is bound with no scope, whatever scope it held",
          bx->last_answer_error == 0 && bx->bind_calls == 1 && bx->last_bind_family == AF_INET6
              && bx->last_bind_scope_id == 0);

    arrange_pinned_listen(AF_INET6, 0);
    snprintf(bx->getsockname_v6_address, sizeof(bx->getsockname_v6_address), "fe80::1");
    const char *out = service_pinned_listen();
    check("an address that needs a scope is never bound, and the listen is refused and named",
          refused_unpinned(out) && bx->bind_calls == 0);
    arrange_pinned_listen(AF_INET6, 0);
    snprintf(bx->getsockname_v6_address, sizeof(bx->getsockname_v6_address), "ff02::1");
    out = service_pinned_listen();
    check("nor is a link-local multicast one", refused_unpinned(out) && bx->bind_calls == 0);
    arrange_pinned_listen(AF_INET6, 0);
    snprintf(bx->getsockname_v6_address, sizeof(bx->getsockname_v6_address), "ff01::1");
    out = service_pinned_listen();
    check("nor an interface-local multicast one", refused_unpinned(out) && bx->bind_calls == 0);

    arrange_pinned_listen(AF_INET, 0);
    bx->bind_result = -1;
    out = service_pinned_listen();
    check("a bind the kernel refuses refuses the listen", refused_unpinned(out));

    arrange_pinned_listen(AF_INET, 0);
    bx->bound_port = 0;
    out = service_pinned_listen();
    check("a socket still without a port after the bind, the no-port option set again, is refused", refused_unpinned(out));

    arrange_pinned_listen(AF_INET, 0);
    bx->setsockopt_fail_level = IPPROTO_IP;
    bx->setsockopt_fail_name = IP_BIND_ADDRESS_NO_PORT;
    bx->setsockopt_errno = EINVAL;
    out = service_pinned_listen();
    check("a no-port option that cannot be cleared refuses the listen", refused_unpinned(out) && bx->bind_calls == 0);

    for (int failing = 2; failing <= 4; failing++) {
        arrange_pinned_listen(AF_INET, 0);
        bx->getsockname_fail_at = failing;
        out = service_pinned_listen();
        check(failing == 2 ? "an address that cannot be read when pinning refuses the listen"
              : failing == 3 ? "nor can one that cannot be read before the guard's bind"
                             : "nor one that cannot be read after it",
              refused_unpinned(out));
    }

    arrange_pinned_listen(AF_INET, FAKE_BOUND_PORT);
    bx->setsockopt_fail_level = SOL_SOCKET;
    bx->setsockopt_fail_name = SO_BINDTODEVICE;
    bx->setsockopt_errno = EPERM;
    out = service_pinned_listen();
    check("a device the kernel will not change, as for an unprivileged guard, refuses the listen", refused_unpinned(out));

    arrange_pinned_listen(AF_INET, FAKE_BOUND_PORT);
    bx->device_read_fails = 1;
    out = service_pinned_listen();
    check("a device that cannot be read back refuses the listen", refused_unpinned(out));

    arrange_pinned_listen(AF_INET, FAKE_BOUND_PORT);
    snprintf(bx->bound_device, sizeof(bx->bound_device), "eth0");
    out = service_pinned_listen();
    check("a device read back as another one refuses the listen", refused_unpinned(out));

    reset_behaviour();
    hold_socket(HELD_UNIX_INODE, HELD_DESCRIPTOR);
    arrange_listen(HELD_UNIX_INODE);
    bx->getsockname_family = AF_UNIX;
    service_once();
    check("a UNIX socket is not pinned, it has no device",
          bx->last_answer_error == 0 && bx->listen_calls == 1 && bx->setsockopt_calls == 0);
}

/* The setsockopt the filter is asked about: the level and name as its second and third arguments. */

static uint32_t socket_option_answer(uint64_t level, uint64_t name) {
    filter_second_argument = level;
    filter_third_argument = name;
    uint32_t answer = run_captured_filter(bx->installed_filter, bx->installed_filter_length,
                                          GUARD_NATIVE_AUDIT_ARCH, __NR_setsockopt, 3);
    filter_second_argument = 0;
    filter_third_argument = 0;
    return answer;
}

static void test_socket_option_filter(void) {
    install_filter_for_inspection();
    check("setsockopt of SO_BINDTODEVICE and SO_BINDTOIFINDEX is refused",
          socket_option_answer(SOL_SOCKET, SO_BINDTODEVICE) == SECCOMP_RET_USER_NOTIF
              && socket_option_answer(SOL_SOCKET, SO_BINDTOIFINDEX) == SECCOMP_RET_USER_NOTIF);
    check("setsockopt of IP_RECVERR and IPV6_RECVERR is refused",
          socket_option_answer(IPPROTO_IP, IP_RECVERR) == SECCOMP_RET_USER_NOTIF
              && socket_option_answer(IPPROTO_IPV6, IPV6_RECVERR) == SECCOMP_RET_USER_NOTIF);
    check("a level and name with high words set are refused all the same, the kernel reads ints",
          socket_option_answer(((uint64_t)1 << 32) | SOL_SOCKET, ((uint64_t)1 << 32) | SO_BINDTODEVICE)
              == SECCOMP_RET_USER_NOTIF);
    check("every other option is allowed, a refused option's number at another level included",
          socket_option_answer(SOL_SOCKET, SO_REUSEADDR) == SECCOMP_RET_ALLOW
              && socket_option_answer(IPPROTO_IP, IP_TOS) == SECCOMP_RET_ALLOW
              && socket_option_answer(IPPROTO_IPV6, IPV6_V6ONLY) == SECCOMP_RET_ALLOW
              && socket_option_answer(IPPROTO_TCP, SO_BINDTODEVICE) == SECCOMP_RET_ALLOW
              && socket_option_answer(IPPROTO_IPV6, IP_RECVERR) == SECCOMP_RET_ALLOW);
    filter_fifth_argument = FAKE_ADDRESS_POINTER;
    check("the blocks after it still see their own calls",
          filter_answer(GUARD_NATIVE_AUDIT_ARCH, __NR_sendto) == SECCOMP_RET_USER_NOTIF
              && filter_answer_fd(GUARD_NATIVE_AUDIT_ARCH, __NR_sendmsg, FAKE_BOOTSTRAP_DESCRIPTOR + 1)
                     == SECCOMP_RET_USER_NOTIF);
    filter_fifth_argument = 0;

    reset_behaviour();
    bx->notif_recv_nr = __NR_setsockopt;
    bx->notif_option_level = SOL_SOCKET;
    bx->notif_option_name = SO_BINDTODEVICE;
    configure_group_lock_attribution(true);
    capture_stderr_begin();
    service_once();
    report_summary();
    const char *out = capture_stderr_end();
    configure_group_lock_attribution(false);
    check("a refused option is answered EACCES, never continued, named, and counted for the network layer",
          answered_not_continued() && bx->last_answer_error == -EACCES
              && holds_line(out, "set the Socket Option SO_BINDTODEVICE")
              && strstr(out, "0 in the filesystem layer, 1 in the network layer and 0 in the timeout layer") != NULL);
}

/* Runs one setsockopt of the command on a socket of the given type and answers the error it got. */
static int option_answer_in_lookup_run(int level, int name, uint8_t type) {
    bx->notif_recv_nr = __NR_setsockopt;
    bx->notif_option_level = level;
    bx->notif_option_name = name;
    bx->readlink_inode = HELD_DATAGRAM_INODE;
    record_socket_type(HELD_DATAGRAM_INODE, type);
    capture_stderr_begin();
    service_once();
    (void)capture_stderr_end();
    return bx->last_answer_error;
}

static void test_lookup_error_queue(void) {
    reset_behaviour();
    (void)configure_name_responder("127.0.0.1:5353");
    int v4 = option_answer_in_lookup_run(IPPROTO_IP, IP_RECVERR, FD_TYPE_DGRAM);
    int v6 = option_answer_in_lookup_run(IPPROTO_IPV6, IPV6_RECVERR, FD_TYPE_DGRAM);
    check("with a name responder a datagram socket's error queue is answered as done, but never set or continued",
          v4 == 0 && v6 == 0 && bx->setsockopt_calls == 0
              && bx->last_answer_flags != SECCOMP_USER_NOTIF_FLAG_CONTINUE);
    check("while SO_BINDTODEVICE stays refused", option_answer_in_lookup_run(SOL_SOCKET, SO_BINDTODEVICE, FD_TYPE_DGRAM) == -EACCES);
    reset_behaviour();
    (void)configure_name_responder("127.0.0.1:5353");
    check("and so does the error queue of a stream socket",
          option_answer_in_lookup_run(IPPROTO_IP, IP_RECVERR, FD_TYPE_STREAM) == -EACCES);
    reset_behaviour();
    check("and that of a datagram socket in a run with no name responder",
          option_answer_in_lookup_run(IPPROTO_IP, IP_RECVERR, FD_TYPE_DGRAM) == -EACCES);
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    bx = mmap(NULL, sizeof(*bx), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (bx == MAP_FAILED) {
        perror("mmap");
        return HARNESS_SETUP_FAILURE;
    }
    reset_behaviour();

    test_rule_parsing();
    test_policy_matching();
    test_mapped_ipv4_destinations();
    test_connect_ranges();
    test_address_and_destination();
    test_format_endpoint();
    test_exit_code_mapping();
    test_child_signal_disposition();
    test_verbose_logging();
    test_read_peer_address_edges();
    test_receive_descriptor();
    test_service_paths();
    test_egress_syscalls();
    test_socket_tracking();
    test_listen_closure();
    test_datagram_mediation();
    test_resolve_mode();
    test_name_answers();
    test_answer_mode();
    test_lookup_redirection();
    test_responder_options();
    test_connect_on_behalf_paths();
    test_connect_keeps_the_modes();
    test_broker_handoff();
    test_supervise_loop();
    test_argument_errors();
    test_egress_filter();
    test_child_setup_failures();
    test_parent_paths();
    test_reporting_options();
    test_report_module();
    test_broker_log_lines();
    test_broker_log_pipe();
    test_broker_token_handoff();
    test_broker_token_answers();
    test_broker_settle();
    test_broker_pipe_hangup_in_supervise();
    test_filter_modes();
    test_report_modes_in_main();
    test_report_mode_decision();
    test_refusals_and_attribution_in_main();
    test_broker_pipe_in_main();
    test_guard_refusals_are_reported();
    test_guard_refusals_that_stay_quiet();
    test_supervisor_answers_the_three_kinds_of_trap();
    test_receive_filter_program();
    test_receive_filter_start();
    test_datagram_socket_filtered();
    test_listen_pinned_to_loopback();
    test_socket_option_filter();
    test_lookup_error_queue();

    printf("\n%d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
