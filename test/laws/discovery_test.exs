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
