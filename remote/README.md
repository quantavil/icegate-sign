# Sign from another machine

`rsign` signs on this machine when the token is plugged in. Otherwise it sends the files to the host over SSH, you type the PIN, and the signed files come back.

## Setup

Uses Tailscale SSH: no keys, passwords or SSH server. Log every machine in to the same Tailscale account.

On the machine that will share its token (Arch or CachyOS), from the repo:

```sh
remote/rsign setup host      # prints the client command
```

If it stops for a kernel-update reboot, reboot and run `remote/rsign setup host` again (or `sudo tailscale set --ssh` after logging in to Tailscale) so Tailscale SSH is enabled. Keep the host awake (no suspend, including on lid close), and disable key expiry for it in the Tailscale admin page (default is 180 days).

On each other machine, from the repo (make sure `~/.local/bin` is in `PATH`):

```sh
remote/rsign setup client USER@HOST_ADDRESS
```

A machine can be both: run both commands, pointing `setup client` at the other machine. Note that moving the USB token to a client only signs locally there if `icegate-sign`, the token driver, and the udev rule are also installed on that machine.

If `tailscale status` warns that `systemd-resolved` and `NetworkManager` are wired together incorrectly (common on Arch/CachyOS, breaking MagicDNS hostnames):

```sh
sudo ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
sudo systemctl restart NetworkManager tailscaled
```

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
