# vbsd-dns: the DNS resolver

## What it is for

Every time a device opens a web page it first asks a **DNS resolver** for the address behind the name. On your
router that resolver is a small program that answers from its memory when it can, asks other servers when it
cannot, and can also answer a few names by itself: `nas.home.example`, say, without anything on the internet
knowing it exists. `vbsd-dns` sets up that resolver through short guided steps: who may ask it, where it
forwards the questions it cannot answer, the names it answers itself, and the domains it refuses to answer.

It works with **Unbound**, the resolver in FreeBSD's base system (the service called `local_unbound`). It does
**not** look after an ad-blocking front end if you run one in front of Unbound; it configures the resolver
behind it. DNS over IPv6 is treated like IPv4 everywhere.

## A few ideas, once

- **Resolver and upstream.** The resolver is the program on your router. An **upstream** is another DNS
  server it forwards questions to, for example your provider's or a public one.
- **Local name.** A name you make up and answer yourself. It must end in something that will never be a real
  domain on the internet for you; `home.example` is a safe choice in this book.
- **Record types.** `A` points a name at an IPv4 address, `AAAA` at an IPv6 address, `CNAME` makes one name an
  alias of another. A **reverse name** (PTR) answers the opposite question, "which name does this address
  have?", which many programs and logs use.
- **Zone.** A domain you answer yourself. A **static** zone says "any name under it that I did not list does
  not exist"; a **transparent** one answers the names you list and asks upstream for the rest.
- **Blocked domain.** A domain the resolver answers with "no such name", for ads and trackers you do not want.
- **Who may ask.** A resolver that answers everyone can be abused from outside. Unbound answers only itself
  until you tell it which networks may ask.

## A prepared example router

The screens in this chapter are the real `vbsd-dns` reading a made-up router from files: a resolver with a few
names, two blocked domains, one forwarded domain and three networks allowed to ask. Nothing on them is applied;
every change is only previewed. (The behaviour with real changes was checked on a test machine; see "What has
been verified" in the reference.)

## The overview

```text
{{#include ../captures/11-overview.txt}}
```

Whether the resolver is running, its version and how long it has been up, how many questions it has answered
and what share came straight from its memory (the **cache**). Then a summary of what `vbsd-dns` has written and,
last, what the **system** sets that this tool does not change: here, everything the resolver cannot answer itself
is sent to one server. That line matters when you add an upstream (below). `f` empties the cache, which is
harmless: it only makes the next questions slower.

Before anything has been written the summary is empty, and the resolver answers only the router itself:

```text
{{#include ../captures/11-overview-new.txt}}
```

The keys: `Tab` and `1` to `5` change screen, `j` and `k` move, `a` adds, `e` or `Enter` changes, `d`
removes, `u` undoes, `r` reads again, `?` is help, `q` quits. On the screens with a list, extra keys
are shown in the bar at the bottom.

## One file

`vbsd-dns` writes **one file**: `/var/unbound/conf.d/vbsd-dns.conf`. The base system's resolver already reads
every `.conf` file in that folder, so nothing else is edited and there is nothing to set up first. If you remove
the tool the file stays and the resolver keeps working. If someone edits the file by hand, the tool shows it
read-only and says why instead of rewriting it, so your hand edit is never lost.

## Local names

```text
{{#include ../captures/11-names.txt}}
```

One row per zone and per name. `a` adds a name: you give the full name, an address (IPv4 or IPv6, the type is
chosen for you) and whether to also answer the reverse question.

```text
{{#include ../captures/11-add-name.txt}}
```

`Tab` or `Enter` moves to the next field; on a field with a choice in angle brackets, `Space` or the arrow keys
change it. After the last field comes the preview:

```text
{{#include ../captures/11-add-name-preview.txt}}
```

Two lines will be added: the name, and its reverse. Names are written in lower case with a dot at the end, the
way the resolver wants them, whatever you typed. `c` adds an **alias**:

```text
{{#include ../captures/11-add-alias-preview.txt}}
```

`z` adds a **local zone**: a whole domain you answer yourself.

```text
{{#include ../captures/11-add-zone.txt}}
```

`e` changes the highlighted row, `d` removes it (after a preview):

```text
{{#include ../captures/11-remove-preview.txt}}
```

What `y` does, in order: waits for any other change in progress, refuses if the file changed since you looked
at it, has Unbound's own checker (`unbound-checkconf`) check a scratch copy of the whole resolver
configuration with your change in it, keeps a backup, installs the new file, reloads the resolver and asks
it whether it is answering. If any step fails, the old file goes back and you are told why. On the example
router nothing can be applied, which is why these captures are previews.

## Upstreams

```text
{{#include ../captures/11-upstreams.txt}}
```

Where the resolver sends the questions it cannot answer. Each row is a domain (or everything), whether the
connection is plain or encrypted, and the servers. In the form **leave "For" empty to mean everything**, or type
a domain such as `corp.example` to send only that domain to its own servers; servers are written
`address[@port][#certificate-name]`, separated by commas.

There is one rule that surprises people. The base system keeps its own forwarder file and already says
"everything goes to this server". Unbound **ignores a second "everything" upstream** without an error, so a
change that adds one would look as if it worked and do nothing. The tool knows:

```text
{{#include ../captures/11-upstream-everything.txt}}
```

It warns in the preview, and if you save anyway the checker's output is read and the change is refused with
the same explanation. Forward particular domains here, or change the system's forwarders.

For **encrypted DNS** (DNS over TLS) choose "Encrypted: yes" and give every server a **certificate name**, the
name its certificate must carry, after a `#`:

```text
{{#include ../captures/11-upstream-tls.txt}}
```

The checker accepts it; whether the server answers is up to the server. Use only upstreams you trust: whoever
runs one sees every name your devices ask for.

## Blocked

```text
{{#include ../captures/11-blocked.txt}}
```

Domains answered with "no such name", together with everything under them. `a` adds one:

```text
{{#include ../captures/11-block-preview.txt}}
```

A domain cannot be both a local zone and blocked; the tool refuses that and says which.

## Who may ask

```text
{{#include ../captures/11-access.txt}}
```

The addresses the resolver **listens on**, the **port** (53 is the usual one) and the networks that may ask,
each with what happens to the others: **allow** answers, **refuse** says "no" politely, **deny** does not
answer at all. If you list an address to listen on and no network that may ask, only the router itself can use
the resolver, and the tool warns about it. It also warns when the router has an IPv6 address but the resolver
listens on IPv4 addresses only, because IPv6 clients cannot ask it then; `l` suggests the next address of the router
that is not listed yet (IPv4 first, then IPv6). `a` adds a rule, `l` adds a listening address, `p` sets the port:

```text
{{#include ../captures/11-rule-preview.txt}}
```

```text
{{#include ../captures/11-port.txt}}
```

Changing a listening address or the port **restarts** the resolver (a reload is not enough); everything else
is a reload. A restart takes a second, during which names are not answered. Keep `127.0.0.1` in the list if the
router itself uses its own resolver.

## Undo

`u` asks, then puts back the version of the file from before your last change, restarts the resolver and
confirms it answers again. It goes back one step: the newest backup, not further.

## From another machine, and in a jail

Everything here works from your own computer with `vbsd-dns --host router`, through the same restricted helper
over ssh. There is no countdown timer for DNS changes, because a DNS change cannot cut your ssh session; the
helper puts the old file back if the checker refuses or the resolver stops answering. If the resolver runs in
a vnet jail, use `--jail NAME`. `vbsd-dns --status` prints one line for scripts.

Only the base system's `local_unbound` is supported so far, not Unbound installed from packages.

## The keys

```text
{{#include ../captures/11-help.txt}}
```
