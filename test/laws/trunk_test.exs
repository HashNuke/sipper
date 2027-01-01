defmodule Sipper.Laws.TrunkTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.{Trunk, TrunkRoute}

  laws "initial INVITE decisions" do
    # The stream owner validates the actual socket and expiry before admission.
    law(registered_or_pinned(listed, pinned, registered),
      requires:
        listed in [true, false] and pinned in [true, false] and registered in [true, false],
      ensures:
        Trunk.stream_allowed?(listed, pinned, registered) == (listed and (pinned or registered)),
      proof: ~LEAN"""
      simp [«registered_or_pinned:requires/3», Lynx.Term.true] at requires
      by_cases l : listed = Lynx.Term.atom "true" <;>
        by_cases p : pinned = Lynx.Term.atom "true" <;>
        by_cases r : registered = Lynx.Term.atom "true" <;>
        simp_all [«registered_or_pinned:ensures/3», Elixir.Sipper.Trunk.«stream_allowed?/3»,
          Lynx.Term.true] <;> rfl
      """
    )

    law(default_port(transport),
      requires: transport in [:udp, :tls],
      ensures: TrunkRoute.default_port(transport) == if(transport == :tls, do: 5061, else: 5060),
      proof: ~LEAN"""
      simp [«default_port:requires/1», Lynx.Term.true] at requires
      by_cases t : transport = Lynx.Term.atom "udp"
      · subst transport
        rfl
      · simp_all
        rfl
      """
    )

    law(verified_tail(p, t),
      requires: p in [true, false] and t in [true, false],
      ensures:
        TrunkRoute.tail_allowed?(:udp, p, t) == (p and t) and
          TrunkRoute.tail_allowed?(:tls, p, t) == (p and t),
      proof: ~LEAN"""
      simp [«verified_tail:requires/2», Lynx.Term.true] at requires
      by_cases paired : p = Lynx.Term.atom "true" <;>
        by_cases valid : t = Lynx.Term.atom "true" <;>
        simp_all [«verified_tail:ensures/2», Elixir.Sipper.TrunkRoute.«tail_allowed?/3»,
          Lynx.Term.true] <;> rfl
      """
    )

    law(proxy_transport(explicit),
      requires: explicit in [true, false],
      ensures:
        Sipper.Account.proxy_transport?(:udp, explicit) == explicit and
          Sipper.Account.proxy_transport?(:tls, explicit) == true and
          Sipper.Account.proxy_transport?(:tcp, explicit) == false,
      proof: ~LEAN"""
      simp [«proxy_transport:requires/1», Lynx.Term.true] at requires
      by_cases t : explicit = Lynx.Term.atom "true"
      · subst explicit
        rfl
      · simp_all
        rfl
      """
    )

    law(unpinned_dialog(matches),
      ensures: TrunkRoute.dialog_allowed?(false, matches) == false,
      proof: ~LEAN"""
      simp [«unpinned_dialog:ensures/1», Elixir.Sipper.TrunkRoute.«dialog_allowed?/2»]
      """
    )

    # Listing is determined by the UDP source allowlist. Once established,
    # even a listed source must match the peer pinned on the invitation.
    law(wrong_dialog_peer(listed),
      requires: listed in [true, false],
      ensures:
        Trunk.peer_allowed?(listed, {{127, 0, 0, 1}, 5060}, {{127, 0, 0, 1}, 5061}) == false,
      proof: ~LEAN"""
      simp [«wrong_dialog_peer:requires/1», Lynx.Term.true] at requires
      simp [«wrong_dialog_peer:ensures/1», Elixir.Sipper.Trunk.«peer_allowed?/3», Erlang.erlang.«=:=/2»]
      split <;> simp_all <;> rfl
      """
    )

    law(unlisted_peer(peer),
      ensures: Trunk.peer_allowed?(false, nil, peer) == false,
      proof: ~LEAN"""
      simp [«unlisted_peer:ensures/1», Elixir.Sipper.Trunk.«peer_allowed?/3»]
      """
    )

    law(permitted_peer(peer),
      ensures: Trunk.peer_allowed?(true, nil, peer) == true,
      proof: ~LEAN"""
      simp [«permitted_peer:ensures/1», Elixir.Sipper.Trunk.«peer_allowed?/3»]
      """
    )

    # The parser supplies an initial nonempty From tag. Neither proxy
    # interface can substitute another dialog's tag.
    law(matched_pair(tag),
      ensures: TrunkRoute.paired_tags?(tag, tag, tag) == true,
      proof: ~LEAN"""
      simp [«matched_pair:ensures/1», Elixir.Sipper.TrunkRoute.«paired_tags?/3»]
      try rfl
      """
    )

    law(wrong_outer(tag, outer, inner),
      requires: outer !== tag,
      ensures: TrunkRoute.paired_tags?(tag, outer, inner) == false,
      proof: ~LEAN"""
      simp [«wrong_outer:requires/3», «wrong_outer:ensures/3», Elixir.Sipper.TrunkRoute.«paired_tags?/3»,
        Erlang.erlang.«=:=/2», Erlang.erlang.«=/=/2», Erlang.erlang.«and/2», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all <;> rfl
      """
    )

    law(wrong_inner(tag, outer, inner),
      requires: inner !== tag,
      ensures: TrunkRoute.paired_tags?(tag, outer, inner) == false,
      proof: ~LEAN"""
      simp [«wrong_inner:requires/3», «wrong_inner:ensures/3», Elixir.Sipper.TrunkRoute.«paired_tags?/3»,
        Erlang.erlang.«=:=/2», Erlang.erlang.«=/=/2», Erlang.erlang.«and/2», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all <;> rfl
      """
    )

    law(direct_rejects_proxy(matching),
      requires: matching in [true, false],
      ensures: TrunkRoute.route_allowed?(:direct, true, matching) == false,
      proof: ~LEAN"""
      simp [«direct_rejects_proxy:ensures/1», Elixir.Sipper.TrunkRoute.«route_allowed?/3»]
      """
    )

    law(proxy_needs_matching_source(loose),
      requires: loose in [true, false],
      ensures: TrunkRoute.route_allowed?(:loose_proxy, loose, false) == false,
      proof: ~LEAN"""
      simp [«proxy_needs_matching_source:ensures/1», Elixir.Sipper.TrunkRoute.«route_allowed?/3»]
      """
    )

    law(unrouted_contact(matches),
      requires: matches in [true, false],
      ensures: TrunkRoute.contact_allowed?(false, matches) == matches,
      proof: ~LEAN"""
      simp [«unrouted_contact:ensures/1», Elixir.Sipper.TrunkRoute.«contact_allowed?/2»]
      """
    )

    law(direct_via_count(count),
      requires: is_integer(count) and count >= 0,
      ensures: TrunkRoute.via_count?(:direct, count) == (count === 1),
      proof: ~LEAN"""
      simp [«direct_via_count:ensures/1», Elixir.Sipper.TrunkRoute.«via_count?/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(reserve_cancel(room),
      requires: room in [true, false],
      ensures: Trunk.capacity?(false, true, room) == true,
      proof: ~LEAN"""
      simp [«reserve_cancel:ensures/1», Elixir.Sipper.Trunk.«capacity?/3»]
      """
    )

    law(unsupported_optional(present),
      requires: present in [true, false],
      ensures: Trunk.body_status(present, false, true) == 488,
      proof: ~LEAN"""
      simp [«unsupported_optional:ensures/1», Elixir.Sipper.Trunk.«body_status/3»]
      """
    )

    law(tag_mismatch(uri),
      requires: uri in [true, false],
      ensures: Trunk.same_party?(uri, false, true) == false,
      proof: ~LEAN"""
      simp [«tag_mismatch:ensures/1», Elixir.Sipper.Trunk.«same_party?/3»]
      """
    )

    law(ending_never_connects(ack),
      ensures: Trunk.after_ack(true, ack) == :bye,
      proof: ~LEAN"""
      simp [«ending_never_connects:ensures/1», Elixir.Sipper.Trunk.«after_ack/2»]
      """
    )

    law(timeout_never_connects(ending),
      ensures: Trunk.after_ack(ending, false) == :bye,
      proof: ~LEAN"""
      simp [«timeout_never_connects:ensures/1», Elixir.Sipper.Trunk.«after_ack/2»]
      """
    )

    law(crossed_byes(ack),
      requires: ack in [true, false],
      ensures: Trunk.remote_end(:accepted, true, ack) == :wait_local,
      proof: ~LEAN"""
      simp [«crossed_byes:ensures/1», Elixir.Sipper.Trunk.«remote_end/3»]
      """
    )

    law(early_bye(ack),
      requires: ack in [true, false],
      ensures: Trunk.remote_end(:pending, false, ack) == :refuse,
      proof: ~LEAN"""
      simp [«early_bye:ensures/1», Elixir.Sipper.Trunk.«remote_end/3»]
      """
    )

    law(optional_dialog_content(present),
      requires: present in [true, false],
      ensures: Trunk.dialog_body?(present, true) == true,
      proof: ~LEAN"""
      simp [«optional_dialog_content:ensures/1», Elixir.Sipper.Trunk.«dialog_body?/2»]
      """
    )

    law(bound_source(same),
      requires: same in [true, false],
      ensures: Trunk.authorized?(true, same) == same,
      proof: ~LEAN"""
      simp [«bound_source:ensures/1», Elixir.Sipper.Trunk.«authorized?/2»]
      """
    )

    law(dispatch_once(phase),
      requires: phase in [:new, :pending, :accepted, :ended],
      ensures: Trunk.transition(phase, :invite) == if(phase === :new, do: :pending, else: phase),
      proof: ~LEAN"""
      simp [«dispatch_once:requires/1», Lynx.Term.true] at requires
      simp [«dispatch_once:ensures/1», Elixir.Sipper.Trunk.«transition/2», Erlang.erlang.«=:=/2»]
      split <;> simp_all
      """
    )

    law(terminal_is_final(event),
      ensures: Trunk.transition(:ended, event) == :ended,
      proof: ~LEAN"""
      simp [«terminal_is_final:ensures/1», Elixir.Sipper.Trunk.«transition/2»]
      """
    )

    law(cancel_after_accept(event),
      ensures: Trunk.transition(:accepted, event) == :accepted,
      proof: ~LEAN"""
      simp [«cancel_after_accept:ensures/1», Elixir.Sipper.Trunk.«transition/2»]
      """
    )
  end

  # Parsing, TLS identity and socket ownership are integration boundaries.
  laws "only the pinned private socket accepts the PBX transport spelling" do
    law(private_socket(octet),
      requires: is_integer(octet) and octet >= 0 and octet <= 255,
      ensures:
        Sipper.SecureRoute.pinned_pbx_contact?(
          {10, 0, 0, octet},
          {:ok, {10, 0, 0, octet}},
          "transport",
          "tls"
        ),
      proof: ~LEAN"""
      simp only [«private_socket:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases octet <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«private_socket:ensures/1», Elixir.Sipper.SecureRoute.«pinned_pbx_contact?/4», Lynx.Term.true]
      all_goals first | rfl | omega | (split <;> simp_all <;> try omega)
      """
    )

    law(wrong_socket(octet),
      requires: is_integer(octet) and octet >= 0 and octet <= 255,
      ensures:
        not Sipper.SecureRoute.pinned_pbx_contact?(
          {10, 0, 0, octet},
          {:ok, {10, 0, 1, octet}},
          "transport",
          "tls"
        ),
      proof: ~LEAN"""
      simp only [«wrong_socket:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases octet <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«wrong_socket:ensures/1», Elixir.Sipper.SecureRoute.«pinned_pbx_contact?/4», Erlang.erlang.«not/1», Lynx.Term.true]
      all_goals first | rfl | omega | (split <;> simp_all <;> try omega)
      """
    )

    law(public_socket(octet),
      requires: is_integer(octet) and octet >= 0 and octet <= 255,
      ensures:
        not Sipper.SecureRoute.pinned_pbx_contact?(
          {203, 0, 113, octet},
          {:ok, {203, 0, 113, octet}},
          "transport",
          "tls"
        )
    )

    law(no_downgrade(octet),
      requires: is_integer(octet) and octet >= 0 and octet <= 255,
      ensures:
        not Sipper.SecureRoute.pinned_pbx_contact?(
          {10, 0, 0, octet},
          {:ok, {10, 0, 0, octet}},
          "transport",
          "udp"
        )
    )
  end

  laws "bounded listener" do
    law(entry_capacity(count, limit),
      requires:
        is_integer(count) and count >= 0 and is_integer(limit) and limit >= 1 and limit <= 1024,
      ensures: Trunk.entry_available?(count, limit) == count < limit,
      proof: ~LEAN"""
      simp only [«entry_capacity:requires/2», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases count <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases limit <;> simp [Lynx.Term.true, Lynx.Term.false] at requires
      simp [«entry_capacity:ensures/2», Elixir.Sipper.Trunk.«entry_available?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«</2»]
      """
    )

    law(expanded(n),
      requires: is_integer(n) and n >= 1 and n <= 1024,
      ensures: TrunkRoute.peer_count_allowed?(n, 1024),
      proof: ~LEAN"""
      simp only [«expanded:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«expanded:ensures/1», Elixir.Sipper.TrunkRoute.«peer_count_allowed?/2», Lynx.Term.true]
      all_goals first | rfl | omega | (split <;> simp_all <;> try omega)
      """
    )

    law(too_many(n),
      requires: is_integer(n) and n > 1024,
      ensures: not TrunkRoute.peer_count_allowed?(n, n),
      proof: ~LEAN"""
      simp only [«too_many:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«too_many:ensures/1», Elixir.Sipper.TrunkRoute.«peer_count_allowed?/2», Erlang.erlang.«not/1», Lynx.Term.true]
      all_goals first | rfl | omega | (split <;> simp_all <;> try omega)
      """
    )

    law(default_limit(n),
      requires: is_integer(n) and n > 64,
      ensures: not TrunkRoute.peer_count_allowed?(n, 64),
      proof: ~LEAN"""
      simp only [«default_limit:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«default_limit:ensures/1», Elixir.Sipper.TrunkRoute.«peer_count_allowed?/2», Erlang.erlang.«not/1», Lynx.Term.true]
      all_goals split <;> simp_all [Int.not_le.mpr requires]
      """
    )
  end
end
