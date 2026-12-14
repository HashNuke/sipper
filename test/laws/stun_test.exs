defmodule Sipper.Laws.StunTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  laws "RFC 8489 Binding response correlation" do
    law(transaction_id(expected, actual),
      ensures: Sipper.Stun.matches?(expected, actual) == (expected === actual),
      proof: ~LEAN"""
      simp [«transaction_id:ensures/2», Elixir.Sipper.Stun.«matches?/2», Erlang.erlang.«==/2», Erlang.erlang.«=:=/2»]
      """
    )
  end
end
