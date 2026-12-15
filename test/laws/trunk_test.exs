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
      ensures: TrunkRoute.tail_allowed?(p, t) == (p and t),
      proof: ~LEAN"""
      simp [«verified_tail:requires/2», Lynx.Term.true] at requires
      by_cases paired : p = Lynx.Term.atom "true" <;>
        by_cases valid : t = Lynx.Term.atom "true" <;>
        simp_all [«verified_tail:ensures/2», Elixir.Sipper.TrunkRoute.«tail_allowed?/2»,
          Lynx.Term.true] <;> rfl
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
end
