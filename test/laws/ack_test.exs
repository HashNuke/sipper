defmodule Sipper.Laws.AckTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.{Ack, Message}

  # Input domain: binary ACK and INVITE branches and a positive CSeq number.
  # Expected result: the production ACK identity carries one Via with the ACK
  # branch, the INVITE CSeq number under ACK, and a branch that differs from
  # the INVITE branch. A non-2xx ACK keeps the original Via identity and CSeq.
  laws "ACK construction and replay identity" do
    law(fresh_branch_rejects_equal(ack_branch, invite_branch),
      requires:
        is_binary(ack_branch) and is_binary(invite_branch) and ack_branch != invite_branch,
      ensures: Ack.fresh_branch?(ack_branch, invite_branch),
      proof: ~LEAN"""
      simp only [«fresh_branch_rejects_equal:ensures/2»,
        Elixir.Sipper.Ack.«fresh_branch?/2»]
      simp only [«fresh_branch_rejects_equal:requires/2», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      rw [requires.1.1, requires.1.2] at *
      simp only [Erlang.erlang.«/=/2», Erlang.erlang.«==/2»] at *
      by_cases heq : Lynx.Term.compare (ack_branch.fuel invite_branch) ack_branch invite_branch = Ordering.eq <;>
        simp [heq] at *
      """
    )

    law(non_2xx_ack_keeps_via_and_cseq(via, cseq),
      requires: is_binary(via) and is_integer(cseq) and cseq >= 0,
      ensures:
        Message.non_2xx_identity(via, cseq) == %{
          via: via,
          cseq: cseq
        },
      proof: ~LEAN"""
      simp [«non_2xx_ack_keeps_via_and_cseq:ensures/2»,
        Elixir.Sipper.Message.«non_2xx_identity/2»]
      """
    )

    law(finalizer_prepends_single_via(via, headers),
      requires: is_binary(via) and is_list(headers),
      ensures: Sipper.AckFields.finalize(headers, via) == [{"Via", via} | headers],
      proof: ~LEAN"""
      simp [«finalizer_prepends_single_via:ensures/2»,
        Elixir.Sipper.AckFields.«finalize/2»]
      """
    )
  end
end
