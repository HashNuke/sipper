defmodule Sipper.Laws.DiscoveryTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Discovery

  # RFC 2181 §5.4.1. Additional data may supply a missing terminal
  # address only through a CNAME learned from the answer section.
  laws "alias authority" do
    law(direct_answer_wins(alias_present),
      ensures: Discovery.DNS.use_additional?(alias_present, true) == false,
      proof: ~LEAN"""
      simp [«direct_answer_wins:ensures/1», Elixir.Sipper.Discovery.DNS.«use_additional?/2»]
      """
    )

    law(missing_answer_requires_alias(alias_present),
      ensures: Discovery.DNS.use_additional?(alias_present, false) == alias_present,
      proof: ~LEAN"""
      simp [«missing_answer_requires_alias:ensures/1», Elixir.Sipper.Discovery.DNS.«use_additional?/2»]
      """
    )
  end

  # RFC 2782 and RFC 3403 §4.1 use unsigned, two-octet ordering fields.
  laws "record validation" do
    law(ordering_field(n),
      requires: is_integer(n),
      ensures: Discovery.valid_u16?(n) == (n >= 0 and n <= 65_535),
      proof: ~LEAN"""
      simp [«ordering_field:ensures/1», Elixir.Sipper.Discovery.«valid_u16?/1»,
        Erlang.erlang.«==/2», Erlang.erlang.«=</2», Erlang.erlang.«>=/2»]
      split <;> simp_all
      """
    )
  end

  # API-001 counts actual resolver invocations and deduplicated destinations
  # per resolution. The limits are local policy for RFC 3263 §§4.1–4.2.
  laws "discovery capacity" do
    law(question_limit(n),
      requires: is_integer(n) and n >= 0,
      ensures: Discovery.within_budget?(:questions, n) == n <= 32,
      proof: ~LEAN"""
      simp [«question_limit:ensures/1», Elixir.Sipper.Discovery.«within_budget?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«=</2»]
      """
    )

    law(destination_limit(n),
      requires: is_integer(n) and n >= 0,
      ensures: Discovery.within_budget?(:destinations, n) == n <= 16,
      proof: ~LEAN"""
      simp [«destination_limit:ensures/1», Elixir.Sipper.Discovery.«within_budget?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«=</2»]
      """
    )
  end

  # Input domain: boolean flags for a secure request and a secure transport.
  # Expected result: a secure request never accepts a plaintext transport.
  laws "client discovery decisions" do
    law(secure_request_rejects_plaintext(secure_transport?),
      ensures: Discovery.candidate_allowed?(true, secure_transport?) == secure_transport?,
      proof: ~LEAN"""
      simp [«secure_request_rejects_plaintext:ensures/1»,
        Elixir.Sipper.Discovery.«candidate_allowed?/2»]
      """
    )

    law(plain_request_allows_any_transport(secure_transport?),
      ensures: Discovery.candidate_allowed?(false, secure_transport?) == true,
      proof: ~LEAN"""
      simp [«plain_request_allows_any_transport:ensures/1»,
        Elixir.Sipper.Discovery.«candidate_allowed?/2»]
      """
    )
  end

  # RFC 3263 §4.3. Only a timeout depends on whether this transaction
  # received a provisional response. Candidate availability is checked by
  # the account separately from eligibility to advance.
  laws "candidate retry eligibility" do
    law(ambiguous_write_stops(phase),
      ensures: Sipper.CallFlow.advance_transport?(:send_failed, phase) == false,
      proof: ~LEAN"""
      simp [«ambiguous_write_stops:ensures/1», Elixir.Sipper.CallFlow.«advance_transport?/2»]
      """
    )

    law(retry_before_write(more),
      requires: is_boolean(more),
      ensures: Sipper.CallFlow.advance_dial?({:error, :stream_lost_before_write}, more) == more,
      proof: ~LEAN"""
      simp only [«retry_before_write:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«retry_before_write:ensures/1», Elixir.Sipper.CallFlow.«advance_dial?/2», Lynx.Term.true, Lynx.Term.false]
      """
    )

    law(no_backup(reason),
      ensures: Sipper.CallFlow.advance_dial?(reason, false) == false,
      proof: ~LEAN"""
      simp [«no_backup:ensures/1», Elixir.Sipper.CallFlow.«advance_dial?/2»]
      """
    )

    law(no_handshake_retry(more),
      ensures: Sipper.CallFlow.advance_dial?({:error, {:tls_handshake, :dial}}, more) == false,
      proof: ~LEAN"""
      simp [«no_handshake_retry:ensures/1», Elixir.Sipper.CallFlow.«advance_dial?/2»]
      """
    )

    law(first_uncertainty(error, later),
      ensures:
        Sipper.CallFlow.attempt_cleanup({:unconfirmed, error}, later) == {:unconfirmed, error},
      proof: ~LEAN"""
      simp [«first_uncertainty:ensures/2», Elixir.Sipper.CallFlow.«attempt_cleanup/2»]
      """
    )

    law(retry_503(seen),
      ensures: Discovery.retry_after_failure?(seen, 503) == true,
      proof: ~LEAN"""
      simp [«retry_503:ensures/1», Elixir.Sipper.Discovery.«retry_after_failure?/2»,
        Elixir.Sipper.Discovery.«eligible_failure?/1»]
      """
    )

    law(retry_transport(seen),
      ensures: Discovery.retry_after_failure?(seen, :transport) == true,
      proof: ~LEAN"""
      simp [«retry_transport:ensures/1», Elixir.Sipper.Discovery.«retry_after_failure?/2»,
        Elixir.Sipper.Discovery.«eligible_failure?/1»]
      """
    )

    law(retry_timer_f(seen),
      requires: is_boolean(seen),
      ensures: Discovery.retry_after_failure?(seen, :timer_f) == not seen,
      proof: ~LEAN"""
      simp only [«retry_timer_f:requires/1», Erlang.erlang.«is_boolean/1»] at requires
      split at requires <;> simp_all [«retry_timer_f:ensures/1»,
        Elixir.Sipper.Discovery.«retry_after_failure?/2»,
        Elixir.Sipper.Discovery.«eligible_failure?/1», Erlang.erlang.«not/1», Lynx.Term.true, Lynx.Term.false]
      """
    )
  end

  # RFC 2782 weight ordering and first-socket dedup use these production
  # predicates. Numeric comparison/draw behavior is covered by ExUnit.
  laws "srv order and socket first use" do
    law(zero_weight_precedes(weight),
      requires: is_integer(weight) and weight >= 0,
      ensures: Discovery.srv_zero_first?(weight) == (weight == 0),
      proof: ~LEAN"""
      simp [«zero_weight_precedes:ensures/1», Elixir.Sipper.Discovery.«srv_zero_first?/1»,
        Erlang.erlang.«==/2»]
      """
    )
  end

  # API-001 selection decisions from the reviewed proof requirements.
  laws "selection arithmetic" do
    law(destination_identity(transport, addr, port, name, ttl, secure),
      ensures:
        Discovery.socket_key(%{
          transport: transport,
          address: addr,
          port: port,
          host: name,
          ttl: ttl,
          secure?: secure
        }) == {transport, addr, port},
      proof: ~LEAN"""
      simp [«destination_identity:ensures/6», Elixir.Sipper.Discovery.«socket_key/1»,
        Lynx.Term.getMapKeys_single, Lynx.Term.mapLookup, List.find?]
      """
    )

    law(naptr_rank(order, best),
      requires: is_integer(order) and is_integer(best),
      ensures:
        Discovery.naptr_order_decision(order, best) ==
          if(order < best, do: :replace, else: if(order == best, do: :retain, else: :exclude)),
      proof: ~LEAN"""
      simp only [«naptr_rank:requires/2», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases order <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases best <;> simp at requires
      simp [«naptr_rank:ensures/2», Elixir.Sipper.Discovery.«naptr_order_decision/2»,
        Erlang.erlang.«</2», Erlang.erlang.«==/2»]
      split <;> simp_all
      split <;> simp_all
      """
    )

    law(admitted_draw(d, total),
      requires: is_integer(d) and is_integer(total),
      ensures: Discovery.valid_draw?(d, total) == (d >= 0 and d <= total),
      proof: ~LEAN"""
      simp only [«admitted_draw:requires/2», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases d <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases total <;> simp at requires
      simp [«admitted_draw:ensures/2», Elixir.Sipper.Discovery.«valid_draw?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«=</2», Erlang.erlang.«>=/2»]
      split <;> simp_all
      """
    )

    law(weight_hit(r, w, d),
      requires: is_integer(r) and is_integer(w) and is_integer(d),
      ensures: Discovery.srv_weight_selected?(r, w, d) == r + w >= d,
      proof: ~LEAN"""
      simp only [«weight_hit:requires/3», Lynx.Term.true, Lynx.Except.andAlso_eq_true] at requires
      cases r <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases w <;> simp at requires
      cases d <;> simp at requires
      simp [«weight_hit:ensures/3», Elixir.Sipper.Discovery.«srv_weight_selected?/3»,
        Erlang.erlang.«==/2», Erlang.erlang.«>=/2»]
      """
    )

    law(priority_is_ordering_key(a, b),
      requires: is_integer(a) and is_integer(b),
      ensures: Discovery.srv_priority_before?(%{priority: a}, %{priority: b}) == a <= b,
      proof: ~LEAN"""
      simp only [«priority_is_ordering_key:requires/2», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases a <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases b <;> simp at requires
      simp [«priority_is_ordering_key:ensures/2»,
        Elixir.Sipper.Discovery.«srv_priority_before?/2», Erlang.erlang.«=</2»,
        Lynx.Term.getMapKeys_single, Lynx.Term.mapLookup, List.find?, Erlang.erlang.«==/2»]
      """
    )

    law(preference_is_ordering_key(preference),
      ensures: Discovery.naptr_preference_key(%{preference: preference}) == preference,
      proof: ~LEAN"""
      simp [«preference_is_ordering_key:ensures/1»,
        Elixir.Sipper.Discovery.«naptr_preference_key/1»,
        Lynx.Term.getMapKeys_single, Lynx.Term.mapLookup, List.find?]
      """
    )

    law(unseen_socket_emits_the_candidate(key, candidate),
      ensures: Discovery.socket_step(false, key, candidate) == {:emit, key, candidate},
      proof: ~LEAN"""
      simp [«unseen_socket_emits_the_candidate:ensures/2»,
        Elixir.Sipper.Discovery.«socket_step/3»]
      """
    )

    law(seen_socket_is_skipped(key, candidate),
      ensures: Discovery.socket_step(true, key, candidate) == :skip,
      proof: ~LEAN"""
      simp [«seen_socket_is_skipped:ensures/2», Elixir.Sipper.Discovery.«socket_step/3»]
      """
    )
  end

  # Single-value boundaries verified as examples, as Lynx recommends for
  # zero-variable laws. The universal branches remain Lean laws above.
  describe "documented failure boundaries" do
    test "a SIPS request conflicts only with an explicit plaintext transport" do
      assert Discovery.secure_transport_conflict?(true, true)
      refute Discovery.secure_transport_conflict?(true, false)
      refute Discovery.secure_transport_conflict?(false, true)
    end

    test "an observed response blocks Timer B and Timer F failover" do
      refute Discovery.retry_after_failure?(true, :timer_b)
      refute Discovery.retry_after_failure?(true, :timer_f)
    end

    test "no response allows Timer B, Timer F and transport failover" do
      assert Discovery.retry_after_failure?(false, :timer_b)
      assert Discovery.retry_after_failure?(false, :timer_f)
      assert Discovery.retry_after_failure?(false, :transport)
    end

    test "503 advances even after a response" do
      assert Discovery.retry_after_failure?(true, 503)
      assert Discovery.retry_after_failure?(false, 503)
    end

    test "only documented failures are eligible" do
      assert Discovery.eligible_failure?(:timer_b)
      assert Discovery.eligible_failure?(:timer_f)
      assert Discovery.eligible_failure?(:transport)
      assert Discovery.eligible_failure?(503)
      refute Discovery.eligible_failure?(488)
    end
  end
end
