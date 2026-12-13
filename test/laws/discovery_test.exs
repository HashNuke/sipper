defmodule Sipper.Laws.DiscoveryTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Discovery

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

    law(observed_response_blocks_failover(eligible?),
      ensures: Discovery.retry_allowed?(true, eligible?) == false,
      proof: ~LEAN"""
      simp [«observed_response_blocks_failover:ensures/1»,
        Elixir.Sipper.Discovery.«retry_allowed?/2»]
      """
    )

    law(no_response_eligible_failure_allows_failover,
      ensures: Discovery.retry_allowed?(false, true) == true,
      proof: ~LEAN"""
      simp [«no_response_eligible_failure_allows_failover:ensures/0»,
        Elixir.Sipper.Discovery.«retry_allowed?/2»]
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
