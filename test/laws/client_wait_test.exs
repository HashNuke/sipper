defmodule Sipper.Laws.ClientWaitTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.Client

  laws "raw response wait" do
    law(expiry(timer),
      requires: timer in [:timer_b, :timer_f],
      ensures:
        Client.normalize_response({:ok, {:timeout, timer}}) ==
          {:error, {:transaction_timeout, timer}},
      proof: ~LEAN"""
      simp [«expiry:ensures/1», Elixir.Sipper.Client.«normalize_response/1»]
      """
    )

    law(transport(reason),
      ensures:
        Client.normalize_response({:error, {:transport_error, reason}}) ==
          {:error, {:transport_error, reason}},
      proof: ~LEAN"""
      simp [«transport:ensures/1», Elixir.Sipper.Client.«normalize_response/1»]
      """
    )
  end
end
