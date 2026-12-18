# Peer compatibility

Choose transport, Digest authentication and inbound routing separately on
each managed account. The following options are available on the development
branch. On 0.7.2 use the previous spellings in the last section.

## A Telnyx credential connection

Start with TLS 1.3. Telnyx requires a [TLS registration for inbound TLS](https://support.telnyx.com/en/articles/4404575-tls-and-srtp).
US and European registrars offered only MD5 Digest in our TLS tests. The
standard profile rejects that challenge. The TLS-specific exception keeps
certificate and service identity checks and still prefers SHA when offered.

Use a dedicated account. Set the username and password in the environment
of your own process. Supply a reachable local IPv4 address and advertised
signaling port. Confirm the [current Telnyx peer addresses](https://sip.telnyx.com/)
and realm for your region. The example uses one US peer. For Europe change
the domain to `sip.telnyx.eu` and the peer to `{{185, 246, 41, 140}, 5061}`.

```elixir
domain = "sip.telnyx.com"
peer = {{192, 76, 120, 10}, 5061}
service = "sip:" <> domain
user = System.fetch_env!("SIP_USERNAME")
host = System.fetch_env!("SIP_LOCAL_IPV4")
{:ok, ip} = :inet.parse_ipv4strict_address(String.to_charlist(host))

credential = Sipper.Credential.new!(
  scope: :origin, service: service, realm: domain, username: user,
  source: {:env, "SIP_PASSWORD"}
)

options = [
  aor: "sip:#{user}@#{domain}", registrar: service, outbound_proxy: service,
  next_hop: peer, dialog_routing: :pinned_proxy, transport: :tls,
  profile: :digest_md5_tls, credentials: [credential, %{credential | scope: :proxy}]
]

{:ok, ua} = Sipper.start_link(account: options, ip: ip, advertised: {host, 25061})
{:ok, binding} = Sipper.register(ua, expires: 600, refresh: {:percent, 90},
  contact_profile: :explicit_tls_transport)

receive do
  {:sipper_registration, ^binding, {:registered, _}} ->
    Sipper.listen(ua, self(), binding: binding, peers: [peer], routing: :loose_proxy)
  {:sipper_registration, ^binding, {:ended, _}} ->
    Sipper.close(ua)
    {:error, :registration_failed}
after
  10_000 ->
    Sipper.close(ua)
    {:error, :registration_timeout}
end
```

The administrator must stay alive and [handle incoming invitations](incoming-calls.md).
For outbound-only use, omit the listener. For shutdown, [remove the binding](registration.md)
and close the account. Configure SRTP in your media stack and on the carrier.
Keep media keys out of unencrypted signaling.

The Contact setting adds `;transport=tls` to REGISTER Contacts. Remove it
when a normal Contact receives calls on the verified stream. It has no effect
on Digest or TLS versions. A peer list controls admission. It does not retry
registration at another address.

## When a peer needs TLS 1.2

Only enable `tls: [allow_tls_1_2: true]` on a TLS account whose peer
cannot negotiate TLS 1.3. Both versions are offered in one handshake.
TLS 1.3 is preferred. TLS 1.2 is limited to ephemeral ECDH with RSA or ECDSA
authentication and AES-GCM. Certificate checks still apply. A failed
handshake never triggers a plaintext retry. Remove the option when the
peer supports TLS 1.3. See [RFC 9325](https://www.rfc-editor.org/rfc/rfc9325.html#section-4.2)
and [RFC 10015](https://www.rfc-editor.org/rfc/rfc10015.html).

## When both endpoints support post-quantum TLS

Set `tls: [post_quantum: :required]` with `transport: :tls` only when the
peer and its certificate chain support ML-DSA-87. This requires TLS 1.3,
ML-KEM-1024 key establishment, ML-DSA-87 signatures and AES-256-GCM with
SHA-384. Use a capable OTP 29 and crypto backend. Unsupported runtimes
reject the option. A conventional peer fails the handshake before SIP.
Combining this option with TLS 1.2 compatibility is an error.

These choices follow the [CNSA 2.0 TLS draft](https://www.ietf.org/archive/id/draft-becker-cnsa2-tls-profile-07.html).
They cover the TLS hop only. They provide no certification, assurance about
other hops, or evidence that Telnyx supports the profile.

## When a peer only supports unencrypted SIP

Prefer a TLS-capable peer. If an isolated network requires MD5 Digest over
plain SIP, set `profile: :digest_md5_unencrypted`, explicitly select
`transport: :udp` or `transport: :tcp`, and supply a numeric `next_hop`
with direct routing. Do not use this profile for public trunks. A fixed
address provides no cryptographic proof of peer identity. Anyone on the
path can read or alter signaling, see call metadata and capture Digest
responses. Digest does not transmit the password itself. Use a distinct,
long random password. Remove the exception once the peer supports SHA.
Moving to SHA alone still leaves the signaling unencrypted.

Inbound UDP needs a separate [trusted peer list](incoming-calls.md#trusted-udp-peers).
Managed TCP supports outbound requests only. Keep the loopback lab profile
for local fixtures.

## Previous spellings

`:tls_legacy_digest` remains an alias for `:digest_md5_tls`.
`:legacy_tls` remains an alias for `:explicit_tls_transport` in
`Sipper.register/2`. Neither option enables TLS 1.2.

## Private Asterisk accounts

For a PBX that rewrites registration Contacts, set `tls_source_port: :advertised`
inside the account. Set the same nonzero port in the top-level `:port` and
`:advertised` options. Use one port per account, direct TLS and a fixed
`:next_hop`. A busy port fails the connection. Other accounts use ephemeral
source ports.

If a PBX returns a numeric `sip:` Contact with the deprecated
`transport=tls` parameter, set `dialog_routing: :private_pbx` on that
account only. Use a named `sip:` outbound proxy for certificate verification,
an RFC 1918 IPv4 next hop and a numeric extension at that exact IP and port.
This mode requires an empty route set and that same socket in the Contact.
It keeps ACK and BYE on the configured TLS proxy. Remove it when the PBX
supports standard Contact routing.
