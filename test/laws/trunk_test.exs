defmodule Sipper.Laws.TrunkTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.Trunk

  laws "initial INVITE decisions" do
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
