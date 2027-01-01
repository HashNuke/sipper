# Receive incoming calls

Use the [managed account](managed-calls.md) that places outbound calls.

Incoming calls are disabled by default. From the account administrator,
monitor the account and enable one direct loopback UDP peer. Here the
administrator also acts as the dispatcher.

```elixir
monitor = Sipper.monitor(account)
peer_address = {{127, 0, 0, 1}, 15060}
{:ok, local_port} = Sipper.listen(account, self(), peer_address, [])
```

The peer sends an INVITE to the existing `local_port` with an SDP offer
and a direct Contact matching the pinned peer. The reported From header
is unverified. This positional loopback profile excludes proxies and public carrier traffic.

1. The dispatcher receives `{:sipper_incoming, invitation, admission}`.
   It can ring with `Sipper.ring(invitation)` or decline with
   `Sipper.decline(invitation, :busy)`.
2. To accept, start a supervised owner with the invitation and admission
   data. Call `Sipper.assign(invitation, owner_pid)` from the dispatcher.
3. On `{:sipper_invitation, ^invitation, :assigned}`, the new owner calls
   `Sipper.accept(invitation, answer_bytes)`. It waits for
   `{:sipper_invitation, ^invitation, :connected}` after ACK.
4. Keep the invitation for `Sipper.hangup(invitation)` and the terminal
   events. If the account goes down first, cleanup is unconfirmed.

Use `Sipper.answer(call, exchange, body)` for a pending SDP exchange on
a call. See the [incoming dispatcher example](https://github.com/HashNuke/sipper/blob/main/examples/managed/README.md#incoming)
for assignment and cleanup.

## Listener capacity

Each listener retains up to 128 incoming invitations by default. To change
this limit, pass an integer from 1 to 1024 when installing the listener.

```elixir
{:ok, port} = Sipper.listen(account, self(), peers: [peer_address], entry_limit: 1000)
```

Pending decisions, accepted calls and entries retained to handle
retransmissions share this budget. A full listener refuses a new eligible
INVITE with 503. Existing calls can still complete. Sipper allocates entries
as invitations arrive. Raising the limit does not reserve space for calls.

The separate `:pending_limit` (default 16, range 1 to 128) still bounds
invitations awaiting the application's decision. Transaction limits also
apply. Measure sustainable capacity with your own traffic before raising
the limit in production.

## Trusted UDP peers

List exact IPv4 or IPv6 address and port pairs in `:peers`. The default limit
is 64. Set `peer_limit: 256`, for example, to raise it for one listener
(maximum 1024). Keep peers in the bind address family. Use separate
accounts for IPv4 and IPv6. IPv6 accepts loopback, global unicast
(`2000::/3`) and unique local (`fc00::/7`) addresses. Use brackets around
IPv6 literals in SIP URIs, such as `sip:600@[2001:db8::1]`.
 Two ports on one address use two entries. The limit
counts signaling peers, independently of call capacity. Bind the account to a reachable interface. If the
public address differs, set `:advertised` on account startup to the
signaling host and port that should appear in Contact.

```elixir
peers = [{{192, 0, 2, 10}, 5060}, {{192, 0, 2, 11}, 5060}]
{:ok, port} = Sipper.listen(account, self(), peers: peers, routing: :loose_proxy)
```

The example addresses are reserved for documentation. Replace them with
the exact sources allowed on your network. UDP source matching provides
no cryptographic authentication. Restrict traffic at the network boundary
and keep treating the caller's From as unverified.

The default `:direct` mode requires a direct Contact and one Via. In
`:loose_proxy` mode the INVITE can have up to eight Vias and one loose
Record-Route pointing back to the sending address and port. Use a SIP
URI with `;lr` and optional `;transport=udp`.

A proxy can also record both its interfaces as described in
[RFC 5658 §5](https://www.rfc-editor.org/rfc/rfc5658.html#section-5).
This profile supports a pair of numeric SIP routes, each with `;r2=on;lr;ftag=TAG`
and optional UDP transport. The `r2` and `ftag` markers are proxy conventions.
They are supported only on a pair. Both tags must match the initial From tag.
The first route must identify the original peer. A third loose numeric route
with an explicit port and one opaque parameter may follow the verified
pair over UDP or TLS. Sipper preserves all
routes in request order and sends BYE to that peer.

Preloaded Route, strict routes and other next hops are refused.
The Contact can identify a
different remote target behind the router. Each dialog stays on its
original peer, including ACK, CANCEL, BYE and response retries. A second
listed peer cannot take over an active dialog.

A wildcard bind requires an advertised address. A loopback bind can only
reach other loopback peers. Keep all listener options in one keyword list.
Both forms use the account's advertised address in response Contacts when set.

An initial Route, an unsupported route set or a valued `;lr=on`
return 403. Without Record-Route, a different Contact address or port
returns 400. The only supported Contact URI parameter is `;transport=udp`.

## Calls on a registered TLS connection

Use a direct TLS account with an advertised address. Register it and wait
for the matching grant before installing the dispatcher.

```elixir
{:ok, binding} = Sipper.register(account, refresh: :auto)
receive do
  {:sipper_registration, ^binding, {:registered, _}} ->
    Sipper.listen(account, self(), binding: binding, peers: [{{192, 0, 2, 10}, 5061}])
  {:sipper_registration, ^binding, {:ended, reason}} ->
    {:error, reason}
after
  10_000 ->
    Sipper.unregister(binding)
    {:error, :timeout}
end
```

The registrar must deliver INVITEs over the same verified TLS connection.
The local port returned at installation can change on reconnect. Sipper
opens no new server socket. Expiry or removal stops new calls. A successful
refresh updates the admitted connection. An existing dialog stays on its
original stream, even for BYE. Restart the account to install a new binding
after removal. This profile excludes RFC 5626 Outbound and SIPS URIs.

The admission includes the TLS server name in `:verified_identity` and
the network endpoint in `:peer`. Treat `:reported_from` and `:reported_to`
as peer assertions. Check the target against your own application records.
For direct delivery use a SIP Contact with the matching IP address and
port (default 5061). Loose routing uses the same address and tag checks as
above. The first hop must match the TLS peer. Sipper tolerates a legacy
TLS transport marker from that peer. The default Contact omits it.
With `routing: :loose_proxy`, a matched pair may have a third loose numeric route with an explicit port
and one opaque parameter as on UDP.
An inner route with absent or UDP transport is carried back to the proxy.
Sipper sends no traffic to that inner address. Media encryption and
authorization of callers belong to your application.

The provider must also reuse that stream for ACK and remote BYE, including
when there is no Record-Route. Requests arriving on a replacement stream
cannot take over the dialog. If the original stream has closed, a local
hangup ends with unconfirmed cleanup. A fresh INVITE arriving after removal
is silently discarded.

### Compatibility with legacy registrars

Use `Sipper.register(ua, contact_profile: :explicit_tls_transport)` only for a registrar
that accepts registration but fails to deliver calls over that TLS connection
without `;transport=tls` on the Contact. This explicit exception to RFC 5630
§5.1.1.1 applies to any direct TLS account using a SIP URI without Outbound.
It covers REGISTER, refresh and removal only. Dialog Contacts stay unchanged.
Remove the option once a registration with the default Contact receives an INVITE over the same TLS stream.
