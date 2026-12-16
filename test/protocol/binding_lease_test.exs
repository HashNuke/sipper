defmodule Sipper.Protocol.BindingLeaseTest do
  use ExUnit.Case, async: false
  alias Sipper.{Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer

  setup ctx do
    owner = self()

    peer =
      Peer.start(fn req ->
        send(owner, {:request, req, System.monotonic_time(:millisecond)})
        nil
      end)

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1", registrar: "sip:127.0.0.1:#{peer.port}"]
      )

    if ctx[:trace_renewal], do: Sipper.TestUDPTrace.start(:sys.get_state(ua).endpoint)
    {:ok, b} = Sipper.register(ua, refresh: ctx[:refresh] || :manual)
    assert_receive {:request, req, _}, 500
    %{peer: peer, ua: ua, b: b, req: req}
  end

  @tag refresh: {:percent, 90}, trace_renewal: true
  test "percentage renewal follows the granted interval even when shorter than requested", ctx do
    endpoint = :sys.get_state(ctx.ua).endpoint
    start = Sipper.TestUDPTrace.sent_at(endpoint, ctx.req)
    grant(ctx, ctx.req, "2")
    assert_receive {:sipper_registration, _, {:registered, %{expires: 2, refresh: :auto}}}, 500
    assert_receive {:request, renewal, _}, 2300
    assert_in_delta Sipper.TestUDPTrace.sent_at(endpoint, renewal) - start, 1800, 170
    assert Message.cseq(renewal) == {elem(Message.cseq(ctx.req), 0) + 1, "REGISTER"}
  end

  @tag refresh: :auto, trace_renewal: true
  test "automatic renewal uses half the grant from transmission", ctx do
    endpoint = :sys.get_state(ctx.ua).endpoint
    start = Sipper.TestUDPTrace.sent_at(endpoint, ctx.req)
    {seq, "REGISTER"} = Message.cseq(ctx.req)

    # Withhold the grant until Timer E repeats the original transaction.
    assert_receive {:request, repeat, _}, 1000
    assert repeat == ctx.req
    assert Sipper.TestUDPTrace.sent_at(endpoint, repeat) > start
    grant(ctx, ctx.req, "2")
    assert_receive {:sipper_registration, _, {:registered, _}}, 500

    assert_receive {:request, renewal, _}, 1200
    assert renewal.method == "REGISTER"
    assert Message.cseq(renewal) == {seq + 1, "REGISTER"}
    assert Message.call_id(renewal) == Message.call_id(ctx.req)
    refute Message.top_via_branch(renewal) == Message.top_via_branch(ctx.req)
    sent = Sipper.TestUDPTrace.sent_at(endpoint, renewal)
    assert_in_delta sent - start, 1000, 190
  end

  @tag refresh: :auto
  test "a maximum grant can be scheduled", ctx do
    grant(ctx, ctx.req, "4294967295")
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    refute_receive {:sipper_registration, _, {:ended, _}}, 150
    assert Process.alive?(ctx.b.flow)
  end

  test "registration cannot activate an already expired grant", ctx do
    Process.sleep(1050)
    grant(ctx, ctx.req, "1")
    assert_receive {:sipper_registration, _, event}, 500
    assert {:ended, {:failed, %Error{kind: :invalid_expiry}}} = event
  end

  test "a successful but already expired replacement supersedes the original grant", ctx do
    grant(ctx, ctx.req, "60")
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    :ok = Sipper.refresh(ctx.b)
    assert_receive {:request, req, _}, 500
    Process.sleep(1100)
    grant(ctx, req, "1")
    assert_receive {:sipper_registration, _, {:lost, :expired}}, 500
    assert_receive {:sipper_registration, _, {:ended, :expired}}, 500
    assert {:error, %Error{kind: :stale_handle}} = Sipper.refresh(ctx.b)
  end

  for evidence <- [:valid, :malformed, :duplicate] do
    @tag evidence: evidence
    test "#{evidence} validation crossing the grant deadline requires private removal", ctx do
      grant(ctx, ctx.req, "1")
      assert_receive {:sipper_registration, _, {:registered, info}}, 500
      :ok = Sipper.refresh(ctx.b)
      assert_receive {:request, req, _}, 500
      flow = ctx.b.flow
      session = :trace.session_create(:grant_validation, self(), [])

      try do
        :trace.function(session, {Sipper.BindingGrant, :resolve, 5}, true, [])
        :trace.process(session, flow, true, [:call, :arity])
        ours = Message.get(req, "Contact") <> ";expires=60"

        suffix =
          case ctx.evidence do
            :valid -> ours
            :malformed -> ours <> ", <bad>"
            :duplicate -> ours <> ", " <> ours
          end

        contacts = String.duplicate("<sip:other@127.0.0.1>;expires=60,", 150)

        Peer.send_message(
          ctx.peer,
          Message.response(req, 200, "OK", [
            {"Contact", contacts <> suffix}
          ])
        )

        assert_receive {:trace, ^flow, :call, {Sipper.BindingGrant, :resolve, 5}}, 500
        true = :erlang.suspend_process(flow)

        try do
          Process.sleep(max(0, info.expires_at_ms - System.monotonic_time(:millisecond) + 60))
        after
          :erlang.resume_process(flow)
        end
      after
        :trace.session_destroy(session)
      end

      assert_receive {:sipper_registration, _, {:lost, :expired}}, 500
      assert_receive {:sipper_registration, _, {:ended, :expired}}, 500
      assert {:error, %Error{kind: :busy}} = Sipper.register(ctx.ua)
      zero = receive_zero("3 REGISTER")
      assert Message.get(zero, "Expires") == "0"
      grant(ctx, zero, "0")
      assert :ok = Sipper.close(ctx.ua, 500)
      refute_received {:sipper_registration, _, _}
    end
  end

  for outcome <- [:timeout, :duplicate, :replaced] do
    @tag outcome: outcome
    test "expiry retains only unresolved earlier refresh evidence after #{outcome}", ctx do
      grant(ctx, ctx.req, "1")
      assert_receive {:sipper_registration, _, {:registered, _}}, 500
      :ok = Sipper.refresh(ctx.b)
      assert_receive {:request, req, _}, 500

      if ctx.outcome == :timeout do
        send(
          :sys.get_state(ctx.ua).endpoint,
          {:timer, {Message.top_via_branch(req), "REGISTER"}, :f}
        )
      else
        ours = Message.get(req, "Contact") <> ";expires=60"

        Peer.send_message(
          ctx.peer,
          Message.response(req, 200, "OK", [{"Contact", ours <> ", " <> ours}])
        )
      end

      assert_receive {:sipper_registration, _, {:refresh_failed, _, _}}, 500

      if ctx.outcome == :replaced do
        :ok = Sipper.refresh(ctx.b)
        assert_receive {:request, replacement, _}, 500
        grant(ctx, replacement, "1")
        assert_receive {:sipper_registration, _, {:refreshed, _}}, 500
      end

      assert_receive {:sipper_registration, _, {:lost, :expired}}, 1500
      assert_receive {:sipper_registration, _, {:ended, :expired}}, 500

      if ctx.outcome == :replaced do
        refute_receive {:request, _, _}, 100
        assert :ok = Sipper.close(ctx.ua, 500)
      else
        assert {:error, %Error{kind: :busy}} = Sipper.register(ctx.ua)
        zero = receive_zero("3 REGISTER")
        assert Message.get(zero, "Expires") == "0"
        Peer.send_message(ctx.peer, Message.response(zero, 403, "Refused"))
        ref = ctx.b.ref

        assert {:error, %Error{kind: :drain_incomplete, incomplete: [^ref]}} =
                 Sipper.close(ctx.ua, 500)
      end

      refute_received {:sipper_registration, _, _}
    end
  end

  test "an old expiry cannot end a newer grant", ctx do
    grant(ctx, ctx.req, "1")
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    :ok = Sipper.refresh(ctx.b)
    assert_receive {:request, req, _}, 500
    grant(ctx, req, "3")
    assert_receive {:sipper_registration, _, {:refreshed, _}}, 500
    refute_receive {:sipper_registration, _, {:lost, _}}, 1200
  end

  test "pending refresh holds the expired key and removes a late grant privately", ctx do
    grant(ctx, ctx.req, "1")
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    :ok = Sipper.refresh(ctx.b)
    assert_receive {:request, req, _}, 500
    assert_receive {:sipper_registration, _, {:lost, :expired}}, 1500
    assert_receive {:sipper_registration, _, {:ended, :expired}}, 500
    assert {:error, %Error{kind: :busy}} = Sipper.register(ctx.ua)
    grant(ctx, req, "60")
    expected = "3 REGISTER"
    zero = receive_zero(expected)
    assert Message.get(zero, "Expires") == "0"
    assert Message.cseq(zero) == {3, "REGISTER"}
    grant(ctx, zero, "0")
    assert :ok = Sipper.close(ctx.ua, 500)
    refute_received {:sipper_registration, _, _}
  end

  test "refresh absence immediately loses the binding", ctx do
    grant(ctx, ctx.req, "60")
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    :ok = Sipper.refresh(ctx.b)
    assert_receive {:request, req, _}, 500
    grant(ctx, req, "0")
    assert_receive {:sipper_registration, _, {:lost, :binding_missing}}, 500

    assert_receive {:sipper_registration, _, {:ended, {:failed, %Error{kind: :binding_missing}}}},
                   500
  end

  for status <- [403, 503] do
    @tag status: status
    test "refresh failure #{status} preserves only the previous deadline", ctx do
      grant(ctx, ctx.req, "1")
      assert_receive {:sipper_registration, _, {:registered, info}}, 500
      :ok = Sipper.refresh(ctx.b)
      assert_receive {:request, req, _}, 500
      Peer.send_message(ctx.peer, Message.response(req, ctx.status, "Failure"))
      assert_receive {:sipper_registration, _, {:refresh_failed, _, snapshot}}, 500
      assert snapshot.expires_at_ms == info.expires_at_ms
      assert_receive {:sipper_registration, _, {:lost, :expired}}, 1500
      assert_receive {:sipper_registration, _, {:ended, :expired}}, 500
    end
  end

  @tag refresh: :auto
  test "automatic retry honors Retry-After within the old grant", ctx do
    grant(ctx, ctx.req, "6")
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    assert_receive {:request, req, _}, 3500
    Peer.send_message(ctx.peer, Message.response(req, 503, "Busy", [{"Retry-After", "2"}]))
    assert_receive {:sipper_registration, _, {:refresh_failed, %{retry_after: 2}, _}}, 500
    refute_receive {:request, _, _}, 1700
    assert_receive {:request, retry, _}, 700
    grant(ctx, retry, "6")
    assert_receive {:sipper_registration, _, {:refreshed, _}}, 500
  end

  @spec receive_zero(binary()) :: Message.t()
  defp receive_zero(expected) do
    assert_receive {:request, req, _}, 500
    if Message.get(req, "CSeq") == expected, do: req, else: receive_zero(expected)
  end

  @spec grant(map(), Message.t(), binary()) :: :ok
  defp grant(ctx, req, expires) do
    Peer.send_message(
      ctx.peer,
      Message.response(req, 200, "OK", [
        {"Contact", Message.get(req, "Contact")},
        {"Expires", expires}
      ])
    )
  end
end
