# Local SIP peer

Run these commands from any Sipper checkout on Linux with Docker, Bash, OpenSSL and flock.

```sh
scripts/asterisk start
scripts/asterisk status
scripts/asterisk test
```

The first start builds the Ubuntu Asterisk package into a local image. The container runs as the Asterisk user with no capabilities. Linux host networking keeps the peer and the client on the same loopback interface. PJSIP listens on UDP 127.0.0.1 port 15060. The two local extensions have no outbound routes. Extension 600 answers and waits up to 30 seconds. Extension 601 rings for up to 30 seconds. Use a PCMU offer. The peer has no web UI.

The test command runs `mix test --only asterisk` in the calling worktree. Extra arguments go to Mix. Each process leases one of 16 accounts for its lifetime. Tests sharing a lease should run serially and clean up their registrations and calls. Use ephemeral client ports. Credentials are random and stored under `${XDG_STATE_HOME:-$HOME/.local/state}/sipper/asterisk`. Keep that directory private and out of version control.

The server stays up for other worktrees. Use `scripts/asterisk stop` to remove the container once all runs have finished. Start it again to rebuild after editing the fixture. The local image and accounts persist.
