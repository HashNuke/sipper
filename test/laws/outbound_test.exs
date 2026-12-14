defmodule Sipper.Laws.OutboundTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Outbound

  # Input domain: integer reg-ids and flow generations. Expected result: only
  # 1..2^31-1 are valid, and only the matching generation applies a disconnect.
  laws "outbound flow decisions" do
    law(pinned_call_requires_original(active),
      ensures: Outbound.receive_on?(active, true, false) == false,
      proof: ~LEAN"""
      simp [«pinned_call_requires_original:ensures/1», Elixir.Sipper.Outbound.«receive_on?/3»]
      """
    )

    law(retained_rejects_unrelated(matched),
      ensures: Outbound.receive_on?(false, false, matched) == false,
      proof: ~LEAN"""
      simp [«retained_rejects_unrelated:ensures/1», Elixir.Sipper.Outbound.«receive_on?/3»]
      """
    )

    law(retry_uses_current_lease(original, renewed),
      ensures: Outbound.lease_deadline(true, original, renewed) === renewed,
      proof: ~LEAN"""
      simp [«retry_uses_current_lease:ensures/2», Elixir.Sipper.Outbound.«lease_deadline/3», Erlang.erlang.«=:=/2»]
      """
    )

    law(initial_uses_snapshot(original, renewed),
      ensures: Outbound.lease_deadline(false, original, renewed) === original,
      proof: ~LEAN"""
      simp [«initial_uses_snapshot:ensures/2», Elixir.Sipper.Outbound.«lease_deadline/3», Erlang.erlang.«=:=/2»]
      """
    )

    law(secure_preload(scheme),
      ensures: Outbound.route_scheme(true, scheme) == "sips",
      proof: ~LEAN"""
      simp [«secure_preload:ensures/1», Elixir.Sipper.Outbound.«route_scheme/2»]
      """
    )

    law(preserve_preload(scheme),
      ensures: Outbound.route_scheme(false, scheme) === scheme,
      proof: ~LEAN"""
      simp [«preserve_preload:ensures/1», Elixir.Sipper.Outbound.«route_scheme/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(retransmit_on_original_socket(live),
      ensures: Outbound.write?(:retransmit, live, true) == true,
      proof: ~LEAN"""
      simp [«retransmit_on_original_socket:ensures/1», Elixir.Sipper.Outbound.«write?/3»]
      """
    )

    law(replaced_socket(kind, live),
      ensures: Outbound.write?(kind, live, false) == false,
      proof: ~LEAN"""
      simp [«replaced_socket:ensures/2», Elixir.Sipper.Outbound.«write?/3»]
      """
    )

    law(ordinary_contact(method),
      ensures: Outbound.contact_suffix(false, method) == "",
      proof: ~LEAN"""
      simp [«ordinary_contact:ensures/1», Elixir.Sipper.Outbound.«contact_suffix/2»]
      """
    )

    law(dialog_contact(enabled),
      requires: enabled == true,
      ensures: Outbound.contact_suffix(enabled, "INVITE") == ";ob",
      proof: ~LEAN"""
      simp [«dialog_contact:requires/1», Erlang.erlang.«==/2»] at requires
      cases enabled <;> simp_all [«dialog_contact:ensures/1», Elixir.Sipper.Outbound.«contact_suffix/2»]
      """
    )

    law(ordinary_ambiguity(identified),
      ensures: Outbound.unnegotiated(identified, :protocol) == :protocol,
      proof: ~LEAN"""
      simp [«ordinary_ambiguity:ensures/1», Elixir.Sipper.Outbound.«unnegotiated/2»]
      """
    )

    law(rejection_precedence(reason, other),
      ensures: Outbound.failure_reason(true, reason, other) === reason,
      proof: ~LEAN"""
      simp [«rejection_precedence:ensures/2», Elixir.Sipper.Outbound.«failure_reason/3», Erlang.erlang.«=:=/2»]
      """
    )

    law(cleanup_requires_both(identified),
      ensures: Outbound.cleanup_confirmed?(identified, :unconfirmed) == false,
      proof: ~LEAN"""
      simp [«cleanup_requires_both:ensures/1», Elixir.Sipper.Outbound.«cleanup_confirmed?/2»]
      """
    )

    law(retiring_pong(partial),
      ensures: Outbound.pong_deadline(true, partial, false) == :ignore,
      proof: ~LEAN"""
      simp [«retiring_pong:ensures/1», Elixir.Sipper.Outbound.«pong_deadline/3»]
      """
    )

    law(expired_route(socket, service),
      ensures: Outbound.reuse?(false, socket, service) == false,
      proof: ~LEAN"""
      simp [«expired_route:ensures/2», Elixir.Sipper.Outbound.«reuse?/3»]
      """
    )

    law(different_service(live, socket),
      ensures: Outbound.reuse?(live, socket, false) == false,
      proof: ~LEAN"""
      simp [«different_service:ensures/2», Elixir.Sipper.Outbound.«reuse?/3»]
      split <;> simp_all
      """
    )

    law(live_edge_route(configured),
      ensures: Outbound.lookup_required?(configured, false) == false,
      proof: ~LEAN"""
      simp [«live_edge_route:ensures/1», Elixir.Sipper.Outbound.«lookup_required?/2»]
      """
    )

    law(complete_target(server, user),
      ensures: Outbound.target_possible?(false, server, user) === server,
      proof: ~LEAN"""
      simp [«complete_target:ensures/2», Elixir.Sipper.Outbound.«target_possible?/3», Erlang.erlang.«=:=/2»]
      """
    )

    law(finishing_frame(valid),
      ensures: Outbound.frame_allowed?(true, valid) === valid,
      proof: ~LEAN"""
      simp [«finishing_frame:ensures/1», Elixir.Sipper.Outbound.«frame_allowed?/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(finishing_cadence(current),
      ensures: Outbound.ping_due?(current, :finishing) === current,
      proof: ~LEAN"""
      simp [«finishing_cadence:ensures/1», Elixir.Sipper.Outbound.«ping_due?/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(pong_timeout(partial),
      ensures: Outbound.pong_deadline(false, partial) == :ignore,
      proof: ~LEAN"""
      simp [«pong_timeout:ensures/1», Elixir.Sipper.Outbound.«pong_deadline/2»]
      """
    )

    law(withdrawn_minimum(negotiated),
      ensures: Outbound.withdrawn(423, negotiated) == :minimum,
      proof: ~LEAN"""
      simp [«withdrawn_minimum:ensures/1», Elixir.Sipper.Outbound.«withdrawn/2»]
      """
    )

    law(withdrawn_denial(status),
      requires:
        is_integer(status) and status >= 400 and status < 500 and status != 423 and status != 439,
      ensures: Outbound.withdrawn(status, false) == :reject,
      proof: ~LEAN"""
      simp only [«withdrawn_denial:requires/1», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases status <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      rename_i n
      have bound : 300 ≤ n := by omega
      simp [«withdrawn_denial:ensures/1», Elixir.Sipper.Outbound.«withdrawn/2»]
      split <;> first | omega | simp_all
      """
    )

    law(withdrawal_before_retry(stopped),
      ensures: Outbound.recovery_action(stopped, true) == :wait,
      proof: ~LEAN"""
      simp [«withdrawal_before_retry:ensures/1», Elixir.Sipper.Outbound.«recovery_action/2»]
      """
    )

    law(retry_chunk(delay),
      requires: is_integer(delay) and delay > 86_400_000,
      ensures: Outbound.timer_chunk(delay) == 86_400_000,
      proof: ~LEAN"""
      simp only [«retry_chunk:requires/1», Lynx.Term.true] at requires
      cases delay <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«retry_chunk:ensures/1», Elixir.Sipper.Outbound.«timer_chunk/1», requires]
      """
    )

    law(retry_floor(jitter, minimum),
      requires: is_integer(jitter) and is_integer(minimum) and minimum > jitter,
      ensures: Outbound.retry_delay(jitter, minimum) === minimum,
      proof: ~LEAN"""
      simp only [«retry_floor:requires/2», Lynx.Term.true] at requires
      cases jitter <;> cases minimum <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«retry_floor:ensures/2», Elixir.Sipper.Outbound.«retry_delay/2», requires]
      """
    )

    law(stale_probe(current, token),
      ensures: Outbound.live_probe?(current, token, true) == (current === token),
      proof: ~LEAN"""
      simp [«stale_probe:ensures/2», Elixir.Sipper.Outbound.«live_probe?/3», Erlang.erlang.«==/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(named_pin(port),
      ensures: Outbound.same_port?(port, port) == true,
      proof: ~LEAN"""
      simp [«named_pin:ensures/1», Elixir.Sipper.Outbound.«same_port?/2»]
      """
    )

    law(literal_edge(pin),
      ensures: Outbound.edge_route(:tls, true, pin) == :refuse,
      proof: ~LEAN"""
      simp [«literal_edge:ensures/1», Elixir.Sipper.Outbound.«edge_route/3»]
      """
    )

    law(outstanding_edge(mode),
      ensures: Outbound.unsupported(mode, true) == :wait,
      proof: ~LEAN"""
      simp [«outstanding_edge:ensures/1», Elixir.Sipper.Outbound.«unsupported/2»]
      """
    )

    law(unapproved_edge(refresh),
      ensures: Outbound.admission(false, refresh) == :reject,
      proof: ~LEAN"""
      simp [«unapproved_edge:ensures/1», Elixir.Sipper.Outbound.«admission/2»]
      """
    )

    law(duplicate_never_admitted(id),
      ensures: Outbound.admit_reg_id?(id, true) == false,
      proof: ~LEAN"""
      simp [«duplicate_never_admitted:ensures/1», Elixir.Sipper.Outbound.«admit_reg_id?/2»]
      """
    )

    law(same_generation_applies(generation),
      requires: is_integer(generation),
      ensures: Outbound.disconnect_applies?(generation, generation) == true,
      proof: ~LEAN"""
      simp [«same_generation_applies:ensures/1», Elixir.Sipper.Outbound.«disconnect_applies?/2»]
      """
    )
  end

  # Single-value boundaries verified as examples, as Lynx recommends.
  describe "documented reg-id boundaries" do
    test "the inclusive reg-id bounds are valid" do
      assert Outbound.valid_reg_id?(1)
      assert Outbound.valid_reg_id?(2_147_483_647)
    end

    test "out-of-range reg-ids are invalid" do
      refute Outbound.valid_reg_id?(0)
      refute Outbound.valid_reg_id?(-1)
      refute Outbound.valid_reg_id?(2_147_483_648)
    end

    test "a stale generation ignores a disconnect" do
      refute Outbound.disconnect_applies?(1, 2)
    end
  end
end
