defmodule Sipper.Laws.RportTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Transport.UDP

  # Input domain: observed received host and rport values, sent-by host/port and
  # source host. Expected result: a populated received/rport pair selects the
  # observed source endpoint for the response.
  laws "rport destination selection" do
    law(rport_selects_observed_source(received, rport, sent_host, sent_port, source_host),
      requires:
        is_binary(received) and is_integer(rport) and is_binary(sent_host) and
          is_integer(sent_port) and is_binary(source_host),
      ensures:
        UDP.choose_destination(received, rport, sent_host, sent_port, source_host) ==
          {:ok, {received, rport}},
      proof: ~LEAN"""
      simp only [«rport_selects_observed_source:requires/5», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases received <;> simp [Erlang.erlang.«is_binary/1», Lynx.Term.true, Lynx.Term.false] at requires
      cases rport <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«rport_selects_observed_source:ensures/5»,
        Elixir.Sipper.Transport.UDP.«choose_destination/5», Erlang.erlang.«==/2»,
        Erlang.erlang.«/=/2», Lynx.Term.true]
      """
    )
  end
end
