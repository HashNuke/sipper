defmodule Sipper.Laws.CallOwnershipTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Call

  # Production uses opaque live handles (nil after end) and local PIDs.
  # The equality decisions hold over arbitrary terms. Process lookup,
  # OTP caller identity and wire effects are exercised separately.
  laws "managed call command ownership" do
    law(no_new_commit_after_stop(action),
      requires: action == :retry or action == :accept,
      ensures: Call.allowed?(true, action) == false,
      proof: ~LEAN"""
      simp [«no_new_commit_after_stop:requires/1», Lynx.Term.true] at requires
      simp [«no_new_commit_after_stop:ensures/1», Elixir.Sipper.Call.«allowed?/2»]
      split <;> simp_all
      """
    )

    law(cleanup_always_allowed(stopped),
      ensures: Call.allowed?(stopped, :cleanup),
      proof: ~LEAN"""
      simp [«cleanup_always_allowed:ensures/1», Elixir.Sipper.Call.«allowed?/2»]
      """
    )

    law(first_stop(cause),
      ensures: Call.intent(nil, cause) == {:send, cause},
      proof: ~LEAN"""
      simp [«first_stop:ensures/1», Elixir.Sipper.Call.«intent/2»]
      """
    )

    law(stop_once(first, cause),
      requires: first != nil,
      ensures: Call.intent(first, cause) == :keep,
      proof: ~LEAN"""
      simp [«stop_once:requires/2», «stop_once:ensures/2», Elixir.Sipper.Call.«intent/2», Erlang.erlang.«/=/2», Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )

    law(owner_on_current_call(handle, owner),
      ensures: Call.authorize(handle, handle, owner, owner) == :ok,
      proof: ~LEAN"""
      simp [«owner_on_current_call:ensures/2», Elixir.Sipper.Call.«authorize/4», Erlang.erlang.«/=/2», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(wrong_handle(current, submitted, caller, owner),
      requires: current != submitted,
      ensures: Call.authorize(current, submitted, caller, owner) == :stale_handle,
      proof: ~LEAN"""
      simp [«wrong_handle:requires/4», «wrong_handle:ensures/4»,
        Elixir.Sipper.Call.«authorize/4», Erlang.erlang.«==/2», Erlang.erlang.«/=/2»,
        Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )

    law(wrong_owner(handle, caller, owner),
      requires: caller != owner,
      ensures: Call.authorize(handle, handle, caller, owner) == :not_owner,
      proof: ~LEAN"""
      simp [«wrong_owner:requires/3», «wrong_owner:ensures/3»,
        Elixir.Sipper.Call.«authorize/4», Erlang.erlang.«==/2», Erlang.erlang.«/=/2»,
        Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )
  end
end
