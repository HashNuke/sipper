defmodule Sipper.Laws.TransactionAbsorptionTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Transaction

  laws "accepted duplicate absorption" do
    law(accepted_absorbs(tx),
      ensures: Transaction.absorption_decision(:accepted, tx) == {:absorbed, tx},
      proof: ~LEAN"""
      simp [«accepted_absorbs:ensures/1»,
        Elixir.Sipper.Transaction.«absorption_decision/2»]
      """
    )
  end
end
