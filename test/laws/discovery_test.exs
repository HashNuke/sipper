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
    law(secure_request_rejects_plaintext,
      ensures: Discovery.candidate_allowed?(true, false) == false,
      proof: ~LEAN"""
      simp [«secure_request_rejects_plaintext:ensures/0»,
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

    law(sips_explicit_plaintext_transport_conflicts,
      ensures: Discovery.secure_transport_conflict?(true, true),
      proof: ~LEAN"""
      simp [«sips_explicit_plaintext_transport_conflicts:ensures/0»,
        Elixir.Sipper.Discovery.«secure_transport_conflict?/2»]
      """
    )

    law(sips_secure_or_default_transport_is_not_a_conflict,
      ensures: not Discovery.secure_transport_conflict?(true, false),
      proof: ~LEAN"""
      simp [«sips_secure_or_default_transport_is_not_a_conflict:ensures/0»,
        Elixir.Sipper.Discovery.«secure_transport_conflict?/2», Erlang.erlang.«not/1»,
        Lynx.Term.true]
      """
    )

    law(plain_scheme_has_no_explicit_transport_conflict(plaintext_transport?),
      ensures: not Discovery.secure_transport_conflict?(false, plaintext_transport?),
      proof: ~LEAN"""
      simp [«plain_scheme_has_no_explicit_transport_conflict:ensures/1»,
        Elixir.Sipper.Discovery.«secure_transport_conflict?/2», Erlang.erlang.«not/1»,
        Lynx.Term.true]
      """
    )

    law(observed_response_blocks_timeout_failover,
      ensures: Discovery.retry_after_failure?(true, :timer_f) == false,
      proof: ~LEAN"""
      simp [«observed_response_blocks_timeout_failover:ensures/0»,
        Elixir.Sipper.Discovery.«retry_after_failure?/2»,
        Elixir.Sipper.Discovery.«eligible_failure?/1», Erlang.erlang.«not/1», Lynx.Term.atom]
      """
    )

    law(no_response_timeout_allows_failover,
      ensures:
        Discovery.retry_after_failure?(false, :timer_b) == true and
          Discovery.retry_after_failure?(false, :timer_f) == true and
          Discovery.retry_after_failure?(false, :transport) == true,
      proof: ~LEAN"""
      simp [«no_response_timeout_allows_failover:ensures/0»,
        Elixir.Sipper.Discovery.«retry_after_failure?/2»,
        Elixir.Sipper.Discovery.«eligible_failure?/1», Erlang.erlang.«not/1», Lynx.Term.atom]
      """
    )

    law(service_unavailable_advances_even_after_response,
      ensures: Discovery.retry_after_failure?(true, 503) == true,
      proof: ~LEAN"""
      simp [«service_unavailable_advances_even_after_response:ensures/0»,
        Elixir.Sipper.Discovery.«retry_after_failure?/2»,
        Elixir.Sipper.Discovery.«eligible_failure?/1», Erlang.erlang.«not/1», Lynx.Term.atom]
      """
    )

    law(absorbs_only_documented_failures,
      ensures:
        Discovery.eligible_failure?(:timer_b) and Discovery.eligible_failure?(:timer_f) and
          Discovery.eligible_failure?(:transport) and Discovery.eligible_failure?(503) and
          Discovery.eligible_failure?(488) == false,
      proof: ~LEAN"""
      simp [«absorbs_only_documented_failures:ensures/0»,
        Elixir.Sipper.Discovery.«eligible_failure?/1»]
      """
    )
  end
end
