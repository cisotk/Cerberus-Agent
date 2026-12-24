# Cerberus agent

Hides ports of a Linux server from the internet, and opens one for one person, for a while, when an administrator signs for it with a fingerprint, a face, a PIN or a security key.

It works with [CISOTK](https://ciso-toolkit.com). It is a small Go program without any outside library: about 1,900 lines to read, without the tests.

## What makes it safe

**It obeys signatures, not CISOTK.** Every order that changes the firewall is signed by an administrator's security key (WebAuthn). The agent checks that signature itself, against the keys written on this server. Somebody who took over CISOTK can't hide or open a port alone. See `proof.go`.

**It can only close.** All its rules are in one table of its own, `inet cerberus`, which can drop a visitor early and nothing else. It never touches another rule, and it can't let anybody through what your own firewall refuses. See `firewall.go`.

**You can't lock yourself out by accident.** After a change you have two and a half minutes to say that you still get in. If you don't, everything goes back. The Linux kernel does the counting: it works even if the agent has crashed or the network is down.

**An opening ends by itself.** The kernel removes it, too.

**There is a way back that needs nobody.** On the server:

    sudo cerberus-agent off

Every port shows again at once, without CISOTK and without the internet.

**It runs with one right.** An ordinary user that can't log in, with the right to change the firewall (`CAP_NET_ADMIN`) and no other. It opens no port, runs one program (`nft`), and writes in one folder.

**There is no command to run something.** An order can say four things: which ports to hide, open these ports to this address, trust this key, stop trusting this key. See `order.go`.

## What a hacked CISOTK could still do

You should know this before you install it.

- Try to trick an administrator who is signing at that moment, for example by showing another address than the one in the order. The attacker would then still need a login on the server.
- End an opening early, or confirm a change that an administrator signed.
- Stop passing orders on. The ports stay as they are, and `cerberus-agent off` still works.
- Read what the agent reports (below).

## Install

You need Linux with systemd and nftables 0.9 or newer (Debian 11, Ubuntu 22.04, RHEL 9 and later have it). In CISOTK, open **Open Ports, Cerberus**, add your security key, and copy the command:

    git clone https://github.com/cisotk/Cerberus-Agent.git && cd Cerberus-Agent
    sudo ./packaging/install.sh --api https://... --site https://ciso-toolkit.com --key cer_... --trust FINGERPRINT

It uses the first of these: a `cerberus-agent` program in this folder, Go to build it from this source, or the latest release after checking its checksum.

**It hides nothing by itself.** At first it only watches which ports are open and who stays connected, so that you see who would lose access.

Try it on a server that doesn't matter first, and keep your host's console within reach.

Options:

| Option | Effect |
| --- | --- |
| `--never 80,443` | ports that must never be hidden, whoever signs |
| `--max-minutes 480` | the longest a port may be opened |
| `--fallback-hours 24` | show every port again after 24 hours without CISOTK. Off by default: somebody who cuts the server off from CISOTK would then see the ports too |

They are written in `/etc/cisotk-cerberus/agent.conf`. Only root can change that file.

To remove it: `sudo ./packaging/install.sh --remove`. Every port it hid shows again.

## On the server

| Command | What it does |
| --- | --- |
| `sudo cerberus-agent status` | what is hidden, who gets in, which keys may give orders |
| `sudo cerberus-agent off` | emergency: show every port |
| `sudo cerberus-agent on` | go back to hiding |
| `sudo cerberus-agent trust KEY` | let one more key give orders, if you lost yours |
| `sudo nft list table inet cerberus` | the rules themselves |
| `journalctl -u cisotk-cerberus` | every order, with the name and the key of who signed it |

## Who gets in

In this order, for a hidden port:

1. The server itself.
2. The addresses you always let in.
3. Your private networks, unless you say no: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (Tailscale and others), 169.254.0.0/16, fc00::/7, fe80::/10.
4. Connections that existed already. Nobody is cut in the middle of work, except by **Close now**.
5. Whoever was let in, until the time is over. A connection in progress then goes on until it ends.

Everybody else gets no answer at all.

## Limits

- TCP only. A VPN on UDP isn't hidden.
- An address isn't a person: everybody behind the same office or mobile network address gets in together.
- Behind a load balancer or a reverse proxy, the server sees the address of that machine, not of the visitor.
- It is for doors that only your team uses. A website, incoming mail or DNS must stay visible.
- A program that empties the whole firewall (`nft flush ruleset`, a restart of `nftables.service`) removes these rules too. The agent puts them back within about five seconds.
- At start-up the rules are back before the network is, through `cisotk-cerberus-boot.service`.

## What it sends to CISOTK

`Report` in `guard.go` lists all of it: its version, the hidden ports, the openings, which ports listen, the addresses that stay connected for more than a minute (never on ports 80 and 443, kept 14 days), how many addresses were turned away, the fingerprints of the trusted keys, the time, and the server's name when it joins. No file, no program name, no traffic.

## Build and test

    go test -race ./...
    CGO_ENABLED=0 go build -trimpath -o cerberus-agent .

The real thing, with the firewall of the kernel and connections between two networks made for the test:

    go test -c -o /tmp/real . && sudo CERBERUS_REAL=1 /tmp/real -test.run 'TestReal$' -test.v

A tag such as `v1.0.0` makes GitHub build the release, with checksums and a signed statement of origin.

Start reading with `guard.go` (what it decides), then `firewall.go`, `proof.go` and `order.go`.

MIT licence. Security problems: see [SECURITY.md](SECURITY.md).
