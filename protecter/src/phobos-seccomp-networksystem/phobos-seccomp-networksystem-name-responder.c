#define _GNU_SOURCE
#include "phobos-seccomp-networksystem-name-responder.h"

#include "phobos-seccomp-networksystem-diagnostics.h"
#include "phobos-seccomp-networksystem-resolve.h"
#include "phobos-seccomp-networksystem-rules.h"

#include <ctype.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <sys/socket.h>

/* The port a nameserver answers on. */
static constexpr uint16_t NAMESERVER_PORT = 53;
/* The address a covered name leads to, 127.0.0.2, the placeholder the network layer writes into
 * /etc/hosts for the names themselves (PHB_BROKER_PLACEHOLDER_IP), and how long it may be kept. */
static const unsigned char PLACEHOLDER_ADDRESS[] = { 127, 0, 0, 2 };
static constexpr unsigned char ANSWER_SECONDS = 60;
/* The layout of a DNS message: the header, the longest name in text and in a label, and the type and
 * class that end a question. */
static constexpr size_t HEADER_LENGTH = 12;
static constexpr size_t NAME_MAXIMUM = 253;
static constexpr size_t LABEL_MAXIMUM = 63;
static constexpr size_t QUESTION_TAIL = 4;
/* The header bits read and written: a response, its opcode, that recursion was asked for and is
 * offered, and the code for a name that does not exist. */
static constexpr unsigned char FLAG_RESPONSE = 0x80;
static constexpr unsigned char OPCODE_MASK = 0x78;
static constexpr unsigned char FLAG_RECURSION_DESIRED = 0x01;
static constexpr unsigned char FLAG_RECURSION_AVAILABLE = 0x80;
static constexpr unsigned char CODE_NAME_ERROR = 3;
/* An A record of the Internet class, and a pointer to the name the question holds. */
static constexpr unsigned char TYPE_A = 1;
static constexpr unsigned char CLASS_INTERNET = 1;
static constexpr unsigned char POINTER_TO_NAME = 0xc0;
/* What stands in a name's text for a byte no host name has, a dot inside a label among them. No rule
 * holds it, so such a name cannot be mistaken for a covered one. */
static constexpr char FOREIGN_BYTE = '?';

static struct sockaddr_in responder;
static struct in6_addr nameservers[NAMESERVERS_MAXIMUM];
static size_t nameserver_count = 0;

/* Reads the name of the one question a query asks into text, and answers where the question ends, or
 * 0 when it does not lie whole inside the query. A compression pointer has nothing to point at in the
 * first name of a message, so its length byte is refused as a label that is too long. */
static size_t read_question(const unsigned char *query, size_t length, char text[NAME_MAXIMUM + 1]) {
    size_t at = HEADER_LENGTH;
    size_t written = 0;
    while (at < length && query[at] != 0) {
        size_t label = query[at++];
        if (label > LABEL_MAXIMUM || at + label > length || written + label + 1 > NAME_MAXIMUM) {
            return 0;
        }
        if (written > 0) {
            text[written++] = '.';
        }
        for (size_t index = 0; index < label; index++) {
            unsigned char byte = query[at++];
            text[written++] = isalnum(byte) || byte == '-' || byte == '_' ? (char)byte : FOREIGN_BYTE;
        }
    }
    text[written] = '\0';
    size_t end = at + 1 + QUESTION_TAIL;
    return end > length ? 0 : end;
}

/* Whether a name is one of the names or lies under one, without regard to case. */
static bool name_covered(const char *name, char *const *names) {
    size_t length = strlen(name);
    for (size_t index = 0; names[index] != nullptr; index++) {
        size_t suffix = strlen(names[index]);
        if (suffix > length || strcasecmp(name + length - suffix, names[index]) != 0) {
            continue;
        }
        if (suffix == length || name[length - suffix - 1] == '.') {
            return true;
        }
    }
    return false;
}

size_t answer_name_query(const unsigned char *query, size_t length, char *const *names, unsigned char *reply) {
    char name[NAME_MAXIMUM + 1];
    if (length < HEADER_LENGTH || (query[2] & (FLAG_RESPONSE | OPCODE_MASK)) || query[4] != 0 || query[5] != 1) {
        return 0;
    }
    size_t end = read_question(query, length, name);
    if (end == 0) {
        return 0;
    }
    const unsigned char *tail = query + end - QUESTION_TAIL;
    bool internet = tail[2] == 0 && tail[3] == CLASS_INTERNET;
    bool covered = internet && name_covered(name, names);
    memset(reply, 0, HEADER_LENGTH);
    memcpy(reply, query, 2);
    reply[2] = FLAG_RESPONSE | (query[2] & FLAG_RECURSION_DESIRED);
    reply[3] = FLAG_RECURSION_AVAILABLE | (covered ? 0 : CODE_NAME_ERROR);
    reply[5] = 1;
    memcpy(reply + HEADER_LENGTH, query + HEADER_LENGTH, end - HEADER_LENGTH);
    if (!covered || tail[0] != 0 || tail[1] != TYPE_A) {
        return end;
    }
    const unsigned char record[] = {
        POINTER_TO_NAME, HEADER_LENGTH, 0, TYPE_A, 0, CLASS_INTERNET, 0, 0, 0, ANSWER_SECONDS,
        0, sizeof(PLACEHOLDER_ADDRESS),
    };
    reply[7] = 1;
    memcpy(reply + end, record, sizeof(record));
    memcpy(reply + end + sizeof(record), PLACEHOLDER_ADDRESS, sizeof(PLACEHOLDER_ADDRESS));
    return end + sizeof(record) + sizeof(PLACEHOLDER_ADDRESS);
}

/* Opens the responder's socket on a loopback port the kernel picks and stores its address. Answers the
 * descriptor, or -1. */
static int open_responder(struct sockaddr_in *local) {
    int descriptor = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (descriptor < 0) {
        return -1;
    }
    memset(local, 0, sizeof(*local));
    local->sin_family = AF_INET;
    local->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(*local);
    if (bind(descriptor, (const struct sockaddr *)local, length) != 0
        || getsockname(descriptor, (struct sockaddr *)local, &length) != 0) {
        close(descriptor);
        return -1;
    }
    return descriptor;
}

int run_answer_mode(char *const *names, FILE *out) {
    struct sockaddr_in local;
    int descriptor = open_responder(&local);
    if (descriptor < 0) {
        report_failure("the name responder cannot listen on loopback: %s", strerror(errno));
        return EXIT_CODE_SETUP_ERROR;
    }
    fprintf(out, "127.0.0.1:%u\n", ntohs(local.sin_port));
    fflush(out);
    for (;;) {
        unsigned char query[NAME_REPLY_MAXIMUM];
        unsigned char reply[NAME_REPLY_MAXIMUM];
        struct sockaddr_in from;
        socklen_t from_length = sizeof(from);
        ssize_t received = recvfrom(descriptor, query, sizeof(query), 0, (struct sockaddr *)&from, &from_length);
        if (received < 0 && errno == EINTR) {
            continue;
        }
        if (received < 0) {
            report_failure("the name responder can no longer receive: %s", strerror(errno));
            close(descriptor);
            return EXIT_CODE_SETUP_ERROR;
        }
        size_t length = answer_name_query(query, (size_t)received, names, reply);
        if (length > 0
            && sendto(descriptor, reply, length, MSG_DONTWAIT, (const struct sockaddr *)&from, from_length) < 0) {
            log_verbose("the name responder could not answer: %s", strerror(errno));
        }
    }
}

bool configure_name_responder(const char *endpoint) {
    struct sockaddr_storage address;
    socklen_t length = 0;
    if (!parse_resolver_endpoint(endpoint, &address, &length) || address.ss_family != AF_INET) {
        return false;
    }
    memcpy(&responder, &address, sizeof(responder));
    return true;
}

bool name_responder_configured(void) {
    return responder.sin_family == AF_INET;
}

bool add_redirected_nameserver(const char *address) {
    struct in_addr v4;
    struct in6_addr v6;
    if (nameserver_count >= NAMESERVERS_MAXIMUM) {
        return false;
    }
    if (inet_pton(AF_INET, address, &v4) == 1) {
        nameservers[nameserver_count++] = canonical_destination(AF_INET, &v4);
    } else if (inet_pton(AF_INET6, address, &v6) == 1) {
        nameservers[nameserver_count++] = v6;
    } else {
        log_verbose("leaving out the nameserver '%s', which is not an address", address);
    }
    return true;
}

bool is_redirected_lookup(const struct destination *where) {
    if (!name_responder_configured() || where->port != NAMESERVER_PORT) {
        return false;
    }
    struct in6_addr asked = canonical_destination(where->family, where->address);
    for (size_t index = 0; index < nameserver_count; index++) {
        if (IN6_ARE_ADDR_EQUAL(&asked, &nameservers[index])) {
            return true;
        }
    }
    return false;
}

const struct sockaddr_in *name_responder_address(void) {
    return &responder;
}

#ifdef PHOBOS_CONNECT_GUARD_UNIT_TEST
void name_responder_reset_for_tests(void) {
    memset(&responder, 0, sizeof(responder));
    nameserver_count = 0;
}
#endif
