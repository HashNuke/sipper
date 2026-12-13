defmodule Sipper.LynxTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  # Smoke test the Elixir-to-Lean toolchain before any protocol laws exist.
  laws "verification toolchain" do
    law(identity(value), requires: value, ensures: value, proof: ~LEAN"exact requires")
  end
end
