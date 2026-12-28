---
title: "[connect]"
sidebar_position: 10
description: "The outbound destinations a command may reach, by host, port and transport."
---

:::tip[Simple Story]
The telephone reaches the numbers on the list.

Somebody outside the room dials each one, checks it against the list first, and hands back the
line. The handset itself cannot dial at all.
:::

## Position in the example policy file

The section documented on this page is marked in red. Every page in this section shows the same
example file, so reading them in order walks it from top to bottom.

```ini title="exercise.cfg"
# Every section this reference documents, gathered in one file so that each page can
# point at its own. A real policy names only what its command needs.

[read]
/srv/reference-data
/opt/toolchain

[execute]
/opt/toolchain

[write]
/var/tmp/workspace

[create]
/var/tmp/workspace

[delete]
/var/tmp/workspace

[create-ipc]
/var/tmp/workspace/run

[create-symlink]
/var/tmp/workspace/build

[restructure]
/var/tmp/workspace

# Devices that may receive ioctl calls, here the pseudo-terminals of the container.
[ioctl]
/dev/pts

# policy-focus-start
[connect]
allow 192.0.2.10:443
allow repo.example.org:443
allow 203.0.113.53:53 udp
# policy-focus-end

[bind]
allow 8080
allow 5353 udp

[accept]
expose 18080 to 8080 from 198.51.100.0/24

[limits]
timeout=120
mem_mb=2048
nproc=256
nofile=1024
fsize_mb=512
cpu=100
```

That file is a catalogue rather than a working configuration. Three of its entries change what
a run needs, and [the Policy Reference index](index.md) says which.

## Syntax

```
allow <host>[:<port>] [udp|tcp]
```

The transport marker is optional and defaults to `tcp`, so a rule written before datagrams
existed keeps its meaning.

| The host may be | Example | How it is held |
| --- | --- | --- |
| an address literal | `allow 192.0.2.10:443` | to that exact address, by the connect guard |
| a loopback name or address | `allow localhost`, `allow [::1]` | to loopback, by the connect guard |
| a range in Classless Inter-Domain Routing (CIDR) notation | `allow 198.51.100.0/24:443` | to that network, by the connect guard |
| a host name | `allow repo.example.org:443` | to the address that name, or the subdomain the command names, resolves to, by the egress broker |
| `*` | `allow *:443` | every host on that port |

Phobos refuses a host name with a star in it, such as `allow *.example.org:443`, with
`PHB-EPOLICY`, for either transport. Write `allow example.org:443`, which covers the subdomains
without a star. The bare `*` is the one star that stays.

An address in the sixth version of the Internet Protocol carries colons of its own, so a port
is written in brackets: `allow [2001:db8::1]:443`, or `allow [2001:db8::1]:*` for every port. Phobos
refuses a bare `allow 2001:db8::1`, because its last group could be a port with the brackets
forgotten. The bare `::1` is accepted.

## Subdomains of a name

A `tcp` rule for a name covers every subdomain of it, at any depth. `allow example.org:443` admits
`example.org`, `api.example.org` and `a.b.example.org`. It does not admit `notexample.org` or
`example.org.evil.test`. The broker resolves the name the command presents and connects only to
that address, for a subdomain as for the name itself.

- **The rule trusts whoever runs the domain.** Name the narrowest host the program needs. A rule
  for a suffix that strangers register names under, such as `github.io` or `co.uk`, admits all of
  them.
- **A lookup of a subdomain leaves the container.** The broker resolves the subdomain through
  `--resolver`, so the nameservers of the domain see whatever labels the command put into it.
- **A single label covers itself alone.** `allow echo:443` opens no subdomain, and neither does a
  name written with its final dot.
- **A `udp` rule covers no subdomain.** It is held to the addresses the exact name had at the start.
- **The command must ask a nameserver over a connected UDP socket.** The GNU C library and Java do.
  Phobos answers the lookup itself with a loopback placeholder, and gives a name no rule covers the
  answer that it does not exist. The guard refuses a resolver that sends without connecting first, as
  musl does, and a lookup over TCP. The exact name works there, through `/etc/hosts`.

## Every port of a host

A rule with no port, or with `*` for the port, covers every port of its host: `allow localhost`,
`allow 192.0.2.10:*`, `allow 198.51.100.0/24`, `allow repo.example.org`. `allow *` covers every
host on every port, so nothing limits where that transport goes. The network layer logs a `NOTICE`
for it, and one line for each other host beyond loopback that a rule opens on every port.

Such a rule has one enforcer fewer. Landlock enforces ports rather than hosts, so it cannot keep one
host open on every port and close the rest. The layer therefore stays off for that transport, and a
rule with a concrete port in the same section gets no kernel rule either. The connect guard holds
both, by address and port, and the egress broker holds a host name. The network layer logs the
ports concerned. Name a port wherever you know it.

A name with no port sends every stream connection of the run to the broker. The broker refuses one
that no address rule allows and that presents no name, after a five-second inspection delay.

A port is a whole number from 1 to 65535. `host:0` names no port that exists and is a policy
mistake, never a licence to switch the port layer off.

## What enforces it

One allow-list becomes three expressions of the same rules:

| Enforcer | What it decides | Where it runs |
| --- | --- | --- |
| the connect guard | host address and port | outside the process, at the seccomp boundary |
| Landlock port rules | the port alone, per transport | in the kernel, through `--connect-tcp` and `--connect-udp` |
| the egress broker | the host name | in an HAProxy the network layer starts for a name rule |

seccomp stops a `connect` before the kernel path where Landlock would check the port, and the
supervisor then connects outside Landlock. Where the guard runs it is therefore the whole
connect boundary, host and port, and the Landlock ports remain a second, kernel-enforced
expression of the same ports.

## The datagram marker

A `udp` rule is handed to Landlock as `--connect-udp`, which is the `CONNECT_SEND_UDP` right
and covers both connecting a datagram socket and sending a datagram. The connect guard enforces
it for the datagram transport apart from the stream one, so a `udp` rule never admits a stream
connection to the same host and port, nor the reverse. Landlock cannot express a `udp` rule that
names a port beside a `udp` rule with no port, so that rule gets no `--connect-udp`.
The guard alone holds it, and it needs no Landlock version 10.

Two limits come with it:

- **The kernel holds its port only from Landlock version 10.** On an older kernel the run goes
  on. `phobos-landlock-filesystem-and-networksystem` leaves the UDP port rules out and warns that
  it cannot enforce them. The connect guard alone holds where a datagram goes, by host and port. `--minimum-landlock-version 10` in the tail flags refuses such a kernel instead.
- **A host name in it is resolved once, at the start.** Host enforcement for a stream rests on the
  Transport Layer Security (TLS) host name, which a datagram does not carry. The network layer
  therefore looks the name up before the command starts, through `--resolver`, and holds the rule
  to the addresses it had then, at most sixteen. The command is shown the same addresses in
  `/etc/hosts`. An address the name gains later is not followed, and a name that does not resolve
  refuses the run. A name with a star in it is refused, as for a stream rule.

## Notes

**A name needs a resolver.** The broker binds the name to its own address by resolving
it, and a `udp` name is resolved once at the start, and the network layer refuses the run with
`PHB-ERUNTIME` where `--resolver` was not given.

**A name rule assumes a networked container.** The broker has to make the onward connection, so
a run with `--network none` cannot serve such a rule. The network layer says so on standard
error before it starts the broker.

**Phobos refuses a wildcard name.** `allow *.example.org:443` ends the run with `PHB-EPOLICY`
when Phobos reads the policy, and so does a hand-written `net.rules` that holds one. Write the
name without the star.

**A concrete stream port beside the shipped base policies has no kernel rule.** Both of them
name three loopback rules with no port. Phobos accepts `allow 192.0.2.10:443` on top of one of
them, and the connect guard alone enforces the port, by host and port, while the network layer
is on. The run's log names the port. A udp rule that names a port beside a udp loopback
wildcard needs no Landlock version 10 either.

**An IPv4-mapped destination is the IPv4 endpoint it maps.** A program that opens an IPv6 socket to reach an
IPv4 peer, as a Java virtual machine does by default, connects to `::ffff:192.0.2.10`. That is the
same endpoint as `192.0.2.10`, so the guard judges it as that address. A literal IPv4 rule,
`localhost` and an IPv4 range cover it exactly as they cover the IPv4 spelling, on the same ports
and the same transport, and no rule covers more through it. An IPv6 literal rule still covers
only the IPv6 address it names. Landlock enforces ports only, from the socket address's port
whatever its family, so its view stays the same.

**The guard names what it refuses under `--debug`.** Run verbosely, it prints each destination the
allow-list does not name by address and port, an IPv6 address in brackets, for example
`refusing connect to a destination the allow-list does not name: [2001:db8::1]:443`.

**There is no separate toggle for opening, sending and receiving.** A rule names a host, a port
and a transport, or it does not.

## Further reading

- [Allowing exactly one host](/user/policy-cookbook/allowing-exactly-one-host): the recipe
- [phobos-networksystem.sh](/user/protect-anything/phobos-network-sh): the layer that applies it
- [HAProxy](/contributor/technologies/haproxy): how the broker decides
