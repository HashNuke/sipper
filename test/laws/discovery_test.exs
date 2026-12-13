defmodule Sipper.Laws.DiscoveryTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Discovery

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
