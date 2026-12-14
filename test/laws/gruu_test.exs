defmodule Sipper.Laws.GruuTest do
  use ExUnit.Case, async: true
  use Lynx.Case
  alias Sipper.Gruu
  # The parser provides validated URI bytes or nil for each usable slot.
  laws "GRUU selection" do
    law(history_persists(marked),
      ensures: Gruu.remember(true, marked) == true,
      proof: ~LEAN"""
      simp [«history_persists:ensures/1», Elixir.Sipper.Gruu.«remember/2»]
      """
    )

    law(scheme_match(secure, sips),
      requires: is_boolean(secure) and is_boolean(sips),
      ensures: Gruu.eligible_scheme?(secure, sips) == (secure === sips),
      proof: ~LEAN"""
      simp only [«scheme_match:requires/2», Erlang.erlang.«is_boolean/1»] at requires
      repeat' first | split at requires | contradiction
      all_goals simp_all [«scheme_match:ensures/2», Elixir.Sipper.Gruu.«eligible_scheme?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(no_dialog_reuse(local, remote),
      requires: is_boolean(local) and is_boolean(remote),
      ensures: Gruu.legacy_allowed?(local, remote) == (not local and not remote),
      proof: ~LEAN"""
      simp only [«no_dialog_reuse:requires/2», Erlang.erlang.«is_boolean/1»] at requires
      repeat' first | split at requires | contradiction
      all_goals simp_all [«no_dialog_reuse:ensures/2», Elixir.Sipper.Gruu.«legacy_allowed?/2»,
        Erlang.erlang.«==/2», Erlang.erlang.«not/1»]
      """
    )

    law(public_first(preferred, temporary),
      requires: is_binary(preferred),
      ensures: Gruu.prefer(preferred, temporary) === preferred,
      proof: ~LEAN"""
      simp [«public_first:requires/2»] at requires
      cases preferred <;> simp_all [Erlang.erlang.«is_binary/1», «public_first:ensures/2», Elixir.Sipper.Gruu.«prefer/2», Erlang.erlang.«=:=/2»]
      """
    )

    law(temporary_fallback(value),
      ensures: Gruu.prefer(nil, value) === value,
      proof: ~LEAN"""
      simp [«temporary_fallback:ensures/1», Elixir.Sipper.Gruu.«prefer/2», Erlang.erlang.«=:=/2»]
      """
    )
  end
end
