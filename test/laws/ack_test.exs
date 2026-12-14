defmodule Sipper.Laws.AckTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.{Ack, Endpoint, Message}

  laws "dialog destination selection" do
    law(retiring_ack(phase),
      ensures: Endpoint.retain_lookup?(phase, false) == false,
      proof: ~LEAN"""
      simp [«retiring_ack:ensures/1», Elixir.Sipper.Endpoint.«retain_lookup?/2»]
      """
    )

    law(pending_at_m(pending),
      ensures: Endpoint.retain_lookup?(:terminated, pending) == pending,
      proof: ~LEAN"""
      simp [«pending_at_m:ensures/1», Elixir.Sipper.Endpoint.«retain_lookup?/2»]
      split <;> simp_all
      """
    )

    law(pinned_dialog(numeric, discovery),
      ensures: Endpoint.dialog_source(true, numeric, discovery) == :pin,
      proof: ~LEAN"""
      simp [«pinned_dialog:ensures/2», Elixir.Sipper.Endpoint.«dialog_source/3»]
      """
    )

    law(learned_service(enabled),
      requires: is_boolean(enabled),
      ensures:
        Endpoint.dialog_source(false, false, enabled) ==
          if(enabled, do: :discovery, else: :direct),
      proof: ~LEAN"""
      simp only [«learned_service:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«learned_service:ensures/1», Elixir.Sipper.Endpoint.«dialog_source/3», Lynx.Term.true, Lynx.Term.false]
      """
    )
  end

  # Input domain: binary ACK and INVITE branches and a positive CSeq number.
  # Expected result: the production ACK identity carries one Via with the ACK
  # branch, the INVITE CSeq number under ACK, and a branch that differs from
  # the INVITE branch. A non-2xx ACK keeps the original Via identity and CSeq.
  laws "ACK construction and replay identity" do
    law(collision_appends_token(branch),
      requires: is_binary(branch),
      ensures: Ack.fresh_branch(branch, branch) == branch <> "x",
      proof: ~LEAN"""
      simp only [«collision_appends_token:requires/1»] at requires
      cases branch <;> simp [Erlang.erlang.«is_binary/1», Lynx.Term.true, Lynx.Term.false] at requires
      rename_i bytes last valid
      split at requires
      case h_2 => simp at requires
      rename_i x b v heq
      cases heq
      have hx : Lynx.Term.Bitstring.integerSegment (.integer 120) (.integer 8) 1 Bool.false =
          .ok (.bitstring ⟨#[120]⟩ 0 (Lynx.Term.Bitstring.valid_aligned _)) :=
        Lynx.Term.Bitstring.integerSegment_byte 120
      simp [«collision_appends_token:ensures/1», Elixir.Sipper.Ack.«fresh_branch/2»,
        Lynx.Term.Bitstring.binarySegment_aligned, hx, Lynx.Term.Bitstring.append, Except.bind]
      """
    )

    law(distinct_branch_is_preserved(ack_branch, invite_branch),
      requires:
        is_binary(ack_branch) and is_binary(invite_branch) and ack_branch != invite_branch,
      ensures: Ack.fresh_branch(ack_branch, invite_branch) == ack_branch,
      proof: ~LEAN"""
      simp only [«distinct_branch_is_preserved:ensures/2»,
        Elixir.Sipper.Ack.«fresh_branch/2»]
      simp only [«distinct_branch_is_preserved:requires/2», Lynx.Term.true,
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

    law(cache_choice_nil_uses_fresh(fresh),
      ensures: Sipper.AckFields.choose(nil, fresh) == fresh,
      proof: ~LEAN"""
      simp [«cache_choice_nil_uses_fresh:ensures/1»,
        Elixir.Sipper.AckFields.«choose/2»]
      """
    )

    law(cache_choice_cached_is_verbatim(ack, destination, fresh),
      ensures: Sipper.AckFields.choose({ack, destination}, fresh) == {ack, destination},
      proof: ~LEAN"""
      simp [«cache_choice_cached_is_verbatim:ensures/3»,
        Elixir.Sipper.AckFields.«choose/2»]
      """
    )
  end
end
