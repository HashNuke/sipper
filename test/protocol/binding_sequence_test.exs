defmodule Sipper.Protocol.BindingSequenceTest do
  use ExUnit.Case, async: false
  alias Sipper.Message
  alias Sipper.TestLoopbackPeer, as: Peer

  setup do
    owner = self()

    peer =
      Peer.start(fn req ->
        send(owner, {:request, req})
        nil
      end)

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: "sip:127.0.0.1:#{peer.port}"]
      )

    {:ok, b} = Sipper.register(ua)
    assert_receive {:request, req}, 500
    %{peer: peer, b: b, req: req, ua: ua}
  end

  for minimum <- [["60"], ["59"], ["4294967296"], ["120", "121"], ["+120"]] do
    @tag minimum: minimum
    test "reject Min-Expires #{inspect(minimum)}", ctx do
      refuse(ctx, ctx.req, ctx.minimum)
      refute_receive {:request, _}, 120
      assert_receive {:sipper_registration, _, {:ended, {:failed, %{kind: :invalid_expiry}}}}, 500
    end
  end

  test "only two increasing 423 retries within one operation", ctx do
    refuse(ctx, ctx.req, ["90"])
    assert_receive {:request, r2}, 500
    refuse(ctx, r2, ["120"])
    assert_receive {:request, r3}, 500
    assert Enum.map([ctx.req, r2, r3], &Message.get(&1, "Expires")) == ["60", "90", "120"]
    refuse(ctx, r3, ["180"])
    refute_receive {:request, _}, 120
    assert_receive {:sipper_registration, _, {:ended, {:failed, %{kind: :invalid_expiry}}}}, 500
  end

  test "second 423 must exceed the preceding requested interval", ctx do
    refuse(ctx, ctx.req, ["90"])
    assert_receive {:request, r2}, 500
    refuse(ctx, r2, ["80"])
    refute_receive {:request, _}, 120
    assert_receive {:sipper_registration, _, {:ended, {:failed, %{kind: :invalid_expiry}}}}, 500
  end

  test "removal cannot turn into a positive registration after 423", ctx do
    grant(ctx, ctx.req)
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    :ok = Sipper.unregister(ctx.b)
    assert_receive {:request, zero}, 500
    assert Message.get(zero, "Expires") == "0"
    refuse(ctx, zero, ["90"])
    refute_receive {:request, _}, 120

    assert_receive {:sipper_registration, _, {:ended, {:removal_unconfirmed, %{status: 423}}}},
                   500
  end

  test "a delayed grant deadline is measured from request transmission", ctx do
    bound = System.monotonic_time(:millisecond) + 60_000
    Process.sleep(100)
    grant(ctx, ctx.req)
    assert_receive {:sipper_registration, _, {:registered, info}}, 500
    assert info.expires_at_ms <= bound
  end

  test "multiple refreshes advance CSeq and preserve Call-ID through removal", ctx do
    grant(ctx, ctx.req)
    assert_receive {:sipper_registration, _, {:registered, _}}, 500

    renewals =
      for _ <- 1..2 do
        :ok = Sipper.refresh(ctx.b)
        assert_receive {:request, req}, 500
        grant(ctx, req)
        assert_receive {:sipper_registration, _, {:refreshed, _}}, 500
        req
      end

    :ok = Sipper.unregister(ctx.b)
    assert_receive {:request, zero}, 500
    all = [ctx.req] ++ renewals ++ [zero]
    assert length(Enum.uniq_by(all, &Message.call_id/1)) == 1
    assert length(Enum.uniq_by(all, &Message.top_via_branch/1)) == 4
    assert Enum.map(all, &Message.cseq/1) == for(n <- 1..4, do: {n, "REGISTER"})
  end

  test "a refresh queued longer than the old submission timeout retains its wire CSeq", ctx do
    grant(ctx, ctx.req)
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    ep = :sys.get_state(ctx.ua).endpoint
    parent = self()
    shim = spawn_link(fn -> forward(ep, parent) end)
    :sys.replace_state(ctx.b.flow, &put_in(&1.flows, [%{hd(&1.flows) | endpoint: shim}]))
    :ok = Sipper.refresh(ctx.b)
    assert_receive :held, 500
    Process.sleep(15_100)
    send(shim, :release)
    assert_receive {:request, refresh}, 1000
    grant(ctx, refresh)
    assert_receive {:sipper_registration, _, event}, 1000
    :sys.replace_state(ctx.b.flow, &put_in(&1.flows, [%{hd(&1.flows) | endpoint: ep}]))
    Process.unlink(shim)
    Process.exit(shim, :kill)
    :ok = Sipper.unregister(ctx.b)
    assert_receive {:request, zero}, 1000
    assert Message.cseq(zero) == {3, "REGISTER"}
    assert {:refreshed, _} = event
  end

  @spec forward(pid(), pid()) :: :ok
  defp forward(ep, parent) do
    receive do
      {:"$gen_call", from, query} when query in [:local_ip, :local_port] ->
        GenServer.reply(from, GenServer.call(ep, query))
        forward(ep, parent)

      message ->
        send(parent, :held)

        receive do
          :release -> send(ep, message)
        end

        forward(ep, parent)
    end
  end

  @spec refuse(map(), Message.t(), [binary()]) :: :ok
  defp refuse(ctx, req, values) do
    Peer.send_message(
      ctx.peer,
      Message.response(req, 423, "Interval Too Brief", Enum.map(values, &{"Min-Expires", &1}))
    )
  end

  @spec grant(map(), Message.t()) :: :ok
  defp grant(ctx, req) do
    Peer.send_message(
      ctx.peer,
      Message.response(req, 200, "OK", [
        {"Contact", Message.get(req, "Contact")},
        {"Expires", "60"}
      ])
    )
  end
end
