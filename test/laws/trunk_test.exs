defmodule Sipper.Laws.TrunkTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.Trunk

  laws "initial INVITE decisions" do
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
