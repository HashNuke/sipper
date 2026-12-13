defmodule Sipper.Laws.DigestTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Digest

  laws "digest nonce count allocation" do
    law(nonce_count_advances(n),
      requires: is_integer(n) and n >= 0 and n < 4_294_967_295,
      ensures: Digest.next_nonce_count(n) == {:ok, n + 1},
      proof: ~LEAN"""
      simp only [«nonce_count_advances:requires/1», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      cases n <;> simp [Erlang.erlang.«is_integer/1», Lynx.Term.true, Lynx.Term.false] at requires
      simp [«nonce_count_advances:ensures/1», Elixir.Sipper.Digest.«next_nonce_count/1»]
      simp [requires.2]
      """
    )

    law(nonce_count_exhausted,
      ensures: Digest.next_nonce_count(4_294_967_295) == {:error, :nonce_count_exhausted},
      proof: ~LEAN"""
      simp [«nonce_count_exhausted:ensures/0», Elixir.Sipper.Digest.«next_nonce_count/1»]
      """
    )
  end
end
