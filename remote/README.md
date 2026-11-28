# Sign from another machine

`rsign` signs on this machine when the token is plugged in. Otherwise it sends the files to the host over SSH, you type the PIN, and the signed files come back.

## Setup

Uses Tailscale SSH: no keys, passwords or SSH server. Log every machine in to the same Tailscale account.

On the machine that will share its token (Arch or CachyOS), from the repo:

```sh
remote/rsign setup host      # prints the client command
```

Keep it awake (no suspend, including on lid close). In the Tailscale admin page, disable key expiry for it.

On each other machine:

```sh
remote/rsign setup client USER@HOST_ADDRESS
```

A machine can be both: run both commands, pointing `setup client` at the other machine.

Windows: install Tailscale for Windows (not inside WSL), run `wsl --install` in PowerShell, then run the client command inside Ubuntu. Windows files are under `/mnt/c/Users/...`.

If a connection prints a login link, open it. Tailscale's default policy asks for this from time to time (`"action": "check"` in the admin page's access controls).

Anyone who controls your Tailscale account or one of its devices can get a shell on the host. Signing needs the token PIN. Where a script supplies it, as `sign-all.py` does, anyone who can run that script on a client can sign without typing it.

## Use

```sh
rsign --check                 # token and signer test, no PIN
rsign invoice.pdf bill.sb     # one PIN prompt; writes name_Signed.ext beside each file
```

`rsign --token` exits 0 when the token is plugged in, here or on the host. `icerun --token` uses it.

`--pin-stdin` reads the PIN from standard input, for scripts. `icegate-client`'s `sign-all.py` uses it, so `icerun` signs through the host once this machine is set up as a client. A script cannot open a Tailscale login link, so set the SSH rule to `"accept"` for unattended use.

A wrong PIN is not retried. Do not keep trying, because the token can lock.
