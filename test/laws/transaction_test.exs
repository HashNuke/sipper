defmodule Sipper.Laws.TransactionTest do
  use ExUnit.Case, async: true
  use Lynx.Case

  alias Sipper.Transaction

  # Input domain: any URI branches and method names that are binaries. Expected
  # result: the production client transaction matcher accepts a response that
  # repeats both the branch and the method of the request.
  laws "client transaction matching" do
    law(same_branch_and_method_matches(branch, method),
      requires: is_binary(branch) and is_binary(method),
      ensures: Transaction.matching_client?(branch, method, branch, method),
      proof: ~LEAN"""
      simp [«same_branch_and_method_matches:ensures/2»,
        «same_branch_and_method_matches:requires/2»,
        Elixir.Sipper.Transaction.«matching_client?/4», Lynx.Except.andAlso_eq_true] at *
      exact requires.1
      """
    )

    law(mismatched_branch_never_matches(branch, method, other_branch, other_method),
      requires:
        is_binary(branch) and is_binary(method) and is_binary(other_branch) and
          is_binary(other_method) and branch != other_branch,
      ensures: not Transaction.matching_client?(branch, method, other_branch, other_method),
      proof: ~LEAN"""
      simp only [«mismatched_branch_never_matches:ensures/4»,
        Elixir.Sipper.Transaction.«matching_client?/4»]
      simp only [«mismatched_branch_never_matches:requires/4», Lynx.Term.true,
        Lynx.Except.andAlso_eq_true] at requires
      rw [requires.1.1.1.1, requires.1.1.2]
      have h := requires.2
      cases he : Lynx.Term.compare (Lynx.Term.fuel branch other_branch) branch other_branch <;>
        simp [Erlang.erlang.«/=/2», Erlang.erlang.«==/2», he, Lynx.Term.true, Lynx.Term.false] at h ⊢
      all_goals rfl
      """
    )

    # Input domain: any transaction state term, including one carrying timers.
    # Expected result: a response that failed the matcher cannot change it.
    law(nonmatching_response_preserves_state(state),
      ensures: Transaction.decide_response(true, false, state) == {:ignore, state},
      proof: ~LEAN"""
      simp [«nonmatching_response_preserves_state:ensures/1»,
        Elixir.Sipper.Transaction.«decide_response/3», Lynx.Term.true]
      """
    )

    law(different_sent_by_port_never_matches(request_port, response_port),
      requires:
        is_integer(request_port) and is_integer(response_port) and
          request_port != response_port,
      ensures:
        not Transaction.matching_sent_by?(
          "127.0.0.1",
          request_port,
          "127.0.0.1",
          response_port
        ),
      proof: ~LEAN"""
      simp only [«different_sent_by_port_never_matches:ensures/2»,
        «different_sent_by_port_never_matches:requires/2»,
        Elixir.Sipper.Transaction.«matching_sent_by?/4»] at *
      simp only [Erlang.erlang.«/=/2», Erlang.erlang.«==/2», Erlang.erlang.«not/1»,
        Lynx.Term.true, Lynx.Term.false] at *
      by_cases heq : Lynx.Term.compare (request_port.fuel response_port) request_port response_port = Ordering.eq <;>
        simp [heq] at *
      """
    )
  end
end
