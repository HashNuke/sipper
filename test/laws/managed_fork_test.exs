defmodule Sipper.Laws.ManagedForkTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Ack

  # The endpoint classifies each successful ACK atomically with its cache
  # update. Compare the selected tag (nil if no winner) and received tag.
  # Cache lifetime and the number of datagrams are wire-test boundaries.
  laws "managed INVITE late success cleanup" do
    # Only managed initial INVITEs carrying an offer can be ACKed at receipt.
    # The cache contains the finished ACK and the original destination.
    law(manual_ack_stays_with_caller(cache, response),
      ensures: Ack.receipt(false, cache, response) == :delegate,
      proof: ~LEAN"""
      simp [«manual_ack_stays_with_caller:ensures/2», Elixir.Sipper.Ack.«receipt/3»]
      """
    )

    law(uncached_success_keeps_response(response),
      ensures: Ack.receipt(true, nil, response) == {:ack, response},
      proof: ~LEAN"""
      simp [«uncached_success_keeps_response:ensures/1», Elixir.Sipper.Ack.«receipt/3»]
      """
    )

    law(duplicate_only_replays(ack, destination, response),
      ensures: Ack.receipt(true, {ack, destination}, response) == {:replay, ack, destination},
      proof: ~LEAN"""
      simp [«duplicate_only_replays:ensures/3», Elixir.Sipper.Ack.«receipt/3»]
      """
    )

    law(replays_do_not_restart_bye(selected, received),
      ensures: Ack.late_action(:replay, selected, received) == :done,
      proof: ~LEAN"""
      simp [«replays_do_not_restart_bye:ensures/2», Elixir.Sipper.Ack.«late_action/3»]
      """
    )

    law(winner_is_preserved(tag),
      ensures: Ack.late_action(:fresh, tag, tag) == :done,
      proof: ~LEAN"""
      simp [«winner_is_preserved:ensures/1», Elixir.Sipper.Ack.«late_action/3»]
      """
    )

    law(fresh_other_leg_is_ended(selected, received),
      requires: selected != received,
      ensures: Ack.late_action(:fresh, selected, received) == :bye,
      proof: ~LEAN"""
      simp [«fresh_other_leg_is_ended:requires/2», «fresh_other_leg_is_ended:ensures/2»,
        Elixir.Sipper.Ack.«late_action/3», Erlang.erlang.«==/2», Erlang.erlang.«/=/2»,
        Lynx.Term.true, Lynx.Term.false] at *
      split <;> simp_all
      """
    )
  end
end
