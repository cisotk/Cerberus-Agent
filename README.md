# Cerberus agent

Keeps the ports of a Linux server the way you want them. You say which ports are open to everybody, and which only to your team. **Every other port is closed, TCP and UDP**, so a port that a program opens later never becomes reachable. Your team's ports open for one person, for a while, when an administrator signs for it with a fingerprint, a face, a PIN or a security key.

You choose for each server:

- **Automatic on**: the agent writes the firewall rules, and puts them back within about a second if something changes them.
- **Automatic off**: the agent writes nothing. It watches, tells you when a port is open that shouldn't be, and CISOTK gives you the same state as an Ansible playbook or Terraform files.

It works with [CISOTK](https://ciso-toolkit.com). It is a small Go program without any outside library: about 2,700 lines to read, without the tests.

## What makes it safe

**It obeys signatures, not CISOTK.** Every order that changes the firewall is signed by an administrator's security key (WebAuthn). The agent checks that signature itself, against the keys written on this server. Somebody who took over CISOTK can't open or close a port alone. See `proof.go`.

**It can only close.** All its rules are in one table of its own, `inet cerberus`, which can drop a visitor early and nothing else. It never touches another rule, and it can't let anybody through what your own firewall refuses. See `firewall.go`.

**You can't lock yourself out by accident.** After a change you have two and a half minutes to say that you still get in. If you don't, everything goes back. The Linux kernel does the counting: it works even if the agent has crashed or the network is down.

**An opening ends by itself.** The kernel removes it, too.

**There is a way back that needs nobody.** On the server:

    sudo cerberus-agent off

Every port shows again at once, without CISOTK and without the internet.

**It runs with one right.** An ordinary user that can't log in, with the right to change the firewall (`CAP_NET_ADMIN`) and no other. It opens no port, runs one program (`nft`), and writes in one folder.

**There is no command to run something.** An order can say four things: how the ports should be, let this address in on these ports, trust this key, stop trusting this key. See `order.go`.

## What a hacked CISOTK could still do

You should know this before you install it.

- Try to trick an administrator who is signing at that moment, for example by showing another address than the one in the order. The attacker would then still need a login on the server.
- End an opening early, or confirm a change that an administrator signed.
- Stop passing orders on. The ports stay as they are, and `cerberus-agent off` still works.
- Change the Ansible or Terraform files before you download them. Read them before you run them, like any code: they are short, and the agent isn't needed for them.
- Read what the agent reports (below).

## Install

You need Linux with systemd and nftables 0.9 or newer (Debian 11, Ubuntu 22.04, RHEL 9 and later have it). In CISOTK, open **Open Ports, Cerberus**, add your security key, and copy the command:

    git clone https://github.com/cisotk/Cerberus-Agent.git && cd Cerberus-Agent
    sudo ./packaging/install.sh --api https://... --site https://ciso-toolkit.com --key cer_... --trust FINGERPRINT

It uses the first of these: a `cerberus-agent` program in this folder, Go to build it from this source, or the latest release after checking its checksum.

**It closes nothing by itself.** At first it only watches which ports are open and who stays connected, so that you see who would lose access.

Try it on a server that doesn't matter first, and keep your host's console within reach.

Options:

| Option | Effect |
| --- | --- |
| `--never 443,51820/udp` | ports that must stay open to everybody, whoever signs |
| `--max-minutes 480` | the longest a port may be opened |
| `--fallback-hours 24` | show every port again after 24 hours without CISOTK. Off by default: somebody who cuts the server off from CISOTK would then see the ports too |

They are written in `/etc/cisotk-cerberus/agent.conf`. Only root can change that file.

To remove it: `sudo ./packaging/install.sh --remove`. Every port it closed shows again.

To update it: `git pull && sudo ./packaging/install.sh`. Version 1 hid only the ports you named. Version 2 keeps those for your team, leaves open what is listening at that moment, and closes every other port. Sign a state in CISOTK to change that.

## On the server

| Command | What it does |
| --- | --- |
| `sudo cerberus-agent status` | how the ports should be, who gets in, which keys may give orders |
| `sudo cerberus-agent off` | emergency: show every port |
| `sudo cerberus-agent on` | go back to your state |
| `sudo cerberus-agent trust KEY` | let one more key give orders, if you lost yours |
| `sudo nft list table inet cerberus` | the rules themselves |
| `journalctl -u cisotk-cerberus` | every order, with the name and the key of who signed it |

## Who gets in

On a port that is open to everybody: everybody, as far as your own firewall lets them. On a port of the team, in this order:

1. The server itself.
2. The addresses you always let in.
3. Your private networks, unless you say no: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 (Tailscale and others), 169.254.0.0/16, fc00::/7, fe80::/10.
4. Connections that existed already. Nobody is cut in the middle of work, except by **Close now**.
5. Whoever was let in, until the time is over. A connection in progress then goes on until it ends.

Everybody else gets no answer at all, on these ports and on every other one. The server itself can still go out, and the answers come back.

## Limits

- With automatic off, the rules that were in force stay until the server restarts. From then on only your playbook keeps it so, and nobody can be let in for a while: only the addresses you always let in reach the team's ports.
- Closed means that no packet gets there. The program behind the port keeps running.
- Only TCP and UDP. Ping and the like pass.
- Containers: a port that Docker publishes to this server is guarded, also when it goes to a container. With Docker's userland proxy switched off, and with Kubernetes, such a port may be missing from the list of open ports, though it is closed all the same.
- An address isn't a person: everybody behind the same office or mobile network address gets in together.
- Behind a load balancer or a reverse proxy, the server sees the address of that machine, not of the visitor.
- A website, incoming mail or DNS must be open to everybody: say so in the state.
- A program that empties the whole firewall (`nft flush ruleset`, a restart of `nftables.service`) removes these rules too. With automatic on, the agent puts them back within about a second.
- At start-up the rules are back before the network is, through `cisotk-cerberus-boot.service`.

## What it sends to CISOTK

`Report` in `guard.go` lists all of it: its version, the state you want, the openings, which ports listen and the name of the user behind each, the addresses that stay connected for more than a minute (never on ports 80 and 443, kept 14 days), how many addresses were turned away, the fingerprints of the trusted keys, the time, and the server's name when it joins. No file, no program name, no traffic.

It also sends the lines it writes in its own journal, so that you can follow it live in CISOTK. They are plain text about orders and ports: control characters are removed, and anything that looks like a password or a key is replaced, here in `output.go` and again in CISOTK.

## Build and test

    go test -race ./...
    CGO_ENABLED=0 go build -trimpath -o cerberus-agent .

The real thing, with the firewall of the kernel and connections between two networks made for the test:

    go test -c -o /tmp/real . && sudo CERBERUS_REAL=1 /tmp/real -test.run 'TestReal$' -test.v

A tag such as `v2.0.0` makes GitHub build the release, with checksums and a signed statement of origin.

Start reading with `guard.go` (what it decides), then `rules.go`, `firewall.go`, `proof.go` and `order.go`.

MIT licence. Security problems: see [SECURITY.md](SECURITY.md).
