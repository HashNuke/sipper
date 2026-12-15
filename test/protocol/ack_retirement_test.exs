defmodule Sipper.Protocol.AckRetirementTest do
  use ExUnit.Case, async: true

  alias Sipper.{Endpoint, Message, Transaction}

  @ip {127, 0, 0, 1}
  @branch "z9hG4bK-accepted"
  @key {@branch, "INVITE"}

  test "Timer M removes every fork for one INVITE and keeps other CSeqs and calls" do
    state = accepted(3)
    {:noreply, next} = Endpoint.handle_info({:timer, @key, :m}, state)
    assert next.routing.ack_keys == index(next.acks)
    assert next.transactions == %{}
    assert next.by_ref == %{}

    assert next.acks ==
             Map.drop(state.acks, [{"target", "local", "a", 1}, {"target", "local", "b", 1}])
  end

  test "Timer M work stays bounded with three thousand unrelated cached ACKs" do
    small = reductions(accepted(10))
    large = reductions(accepted(3000))
    assert large <= small + 2_000, "Timer M used #{small} reductions at 10 and #{large} at 3000"
  end

  @spec reductions(Endpoint.state()) :: non_neg_integer()
  defp reductions(state) do
    :erlang.garbage_collect()
    {:reductions, before} = Process.info(self(), :reductions)
    {:noreply, next} = Endpoint.handle_info({:timer, @key, :m}, state)
    {:reductions, after_expiry} = Process.info(self(), :reductions)
    assert map_size(next.acks) == map_size(state.acks) - 2
    assert next.routing.ack_keys == index(next.acks)
    after_expiry - before
  end

  @spec index(map()) :: Sipper.Ack.index()
  defp index(acks) do
    Map.new(Enum.group_by(Map.keys(acks), fn {id, _, _, n} -> {id, n} end), fn {group, keys} ->
      {group, Map.new(keys, &{&1, true})}
    end)
  end

  @spec accepted(pos_integer()) :: Endpoint.state()
  defp accepted(count) do
    invite =
      Message.request("INVITE", "sip:b@127.0.0.1")
      |> Message.add("Call-ID", "target")
      |> Message.add("CSeq", "1 INVITE")

    tx = %Transaction{
      kind: :client_invite,
      state: :accepted,
      request: invite,
      branch: @branch,
      timers: %{m: 32_000}
    }

    record = %{
      tx: tx,
      request: invite,
      ref: make_ref(),
      timer_refs: %{},
      failed_offers: %{},
      deferred_acks: %{}
    }

    value = {Message.request("ACK", "sip:b@127.0.0.1"), {@ip, 5060}}
    unrelated = Map.new(1..count, fn i -> {{"other-#{i}", "local", "a", 1}, value} end)

    acks =
      Map.merge(unrelated, %{
        {"target", "local", "a", 1} => value,
        {"target", "local", "b", 1} => value,
        {"target", "local", "a", 2} => value
      })

    %Endpoint{
      transactions: %{@key => record},
      by_ref: %{record.ref => record},
      acks: acks,
      routing: %{%Endpoint{}.routing | ack_keys: index(acks)}
    }
  end
end
