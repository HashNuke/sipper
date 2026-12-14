defmodule Sipper.Protocol.CallCancellationTest do
  use ExUnit.Case, async: false

  alias Sipper.Message
  alias Sipper.TestLoopbackPeer, as: Peer

  test "termination prevents a signed retry even while the worker is stalled" do
    variable = "SIPPER_TEST_CANCEL_#{System.unique_integer([:positive])}"
    System.put_env(variable, "fixture")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    {ua, call, peer, invite} = dial([], [credential])
    :sys.suspend(call.flow)
    assert :ok = Sipper.media_failed(call)
    assert_receive {:sipper_call, ^call, {:ending, :media_failed}}, 1_000

    challenge =
      invite
      |> response(401, "Unauthorized")
      |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))

    :ok = Peer.send_message(peer, challenge)
    assert_receive {:request, %{method: "ACK"}}, 1_000
    Process.sleep(100)
    :sys.resume(call.flow)
    assert Enum.count(Peer.requests(peer), &(&1.method == "INVITE")) == 1
    assert_receive {:sipper_call, ^call, {:ended, :media_failed, :final_acked}}, 1_000
    assert Enum.count(Peer.requests(peer), &(&1.method == "INVITE")) == 1
    assert :ok = Sipper.close(ua)
  end

  test "an admitted stop does not queue behind an unrelated OPTIONS write" do
    {ua, call, peer, invite} = dial([])
    ep = :sys.get_state(ua).endpoint
    :sys.suspend(ep)
    {:ok, probe} = Sipper.options(ua, "sip:600@127.0.0.1")

    task =
      Task.async(fn ->
        Process.sleep(500)
        :sys.resume(ep)
      end)

    Process.sleep(60)
    start = System.monotonic_time(:millisecond)
    assert :ok = Sipper.media_failed(call)
    assert System.monotonic_time(:millisecond) - start < 200
    assert_receive {:sipper_call, ^call, {:ending, :media_failed}}
    :ok = Task.await(task)
    assert_receive {:request, %{method: "OPTIONS"} = options}
    :ok = Peer.send_message(peer, response(options, 200, "OK"))
    :ok = Peer.send_message(peer, response(invite, 486, "Busy Here"))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}
    assert_receive {:sipper_call, ^call, {:ended, :media_failed, :final_acked}}
    assert :ok = Sipper.close(ua)
  end

  test "an earlier administrative close owns the termination cause" do
    {ua, call, peer, invite} = dial([])
    :sys.suspend(call.flow)
    parent = self()

    task =
      Task.async(fn ->
        receive do
          :resume -> :ok
        end

        Process.sleep(100)
        :sys.resume(call.flow)
        Peer.send_message(peer, response(invite, 486, "Busy Here"))
        send(parent, :resumed)
      end)

    send(
      ua,
      {:"$gen_call", {self(), :close_result},
       {:close, System.monotonic_time(:millisecond) + 2000}}
    )

    assert :sys.get_state(ua).closing
    assert :ok = Sipper.media_failed(call)
    send(task.pid, :resume)
    assert_receive {:sipper_call, ^call, {:ending, :closing}}, 500
    assert_receive {:sipper_call, ^call, {:ended, :closing, :final_acked}}, 500
    assert_receive {:close_result, :ok}, 1000
    Task.await(task)
  end

  test "managed INVITE setup does not reenter the endpoint after the write" do
    peer = Peer.start(fn _ -> nil end)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {peer.ip, peer.port}])

    endpoint = :sys.get_state(ua).endpoint

    :ok =
      :sys.install(
        endpoint,
        {fn
           test, {:in, {:"$gen_call", _, {:request_info, _}}}, _ ->
             send(test, :second_lookup)
             test

           test, _, _ ->
             test
         end, self()}
      )

    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: "offer")
    # The notification is already queued before the endpoint replies.
    _ = :sys.get_state(call.flow)
    assert %Message{method: "INVITE"} = :sys.get_state(call.flow).invite
    refute_received :second_lookup
  end

  test "call admission and repeated termination do not wait for the endpoint" do
    owner = self()

    peer =
      Peer.start(fn packet ->
        send(owner, {:request, packet})
        nil
      end)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {peer.ip, peer.port}])

    endpoint = :sys.get_state(ua).endpoint
    :ok = :sys.suspend(endpoint)

    task =
      Task.async(fn ->
        Process.sleep(450)
        :sys.resume(endpoint)
      end)

    start = System.monotonic_time(:millisecond)
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: "offer")
    assert System.monotonic_time(:millisecond) - start < 200
    # Keep both commands inside the same termination window. The queued
    # INVITE can otherwise retire before the second command is submitted.
    :erlang.suspend_process(call.flow)

    try do
      assert :ok = Sipper.media_failed(call)
      assert :ok = Sipper.hangup(call)
      assert System.monotonic_time(:millisecond) - start < 200
    after
      :erlang.resume_process(call.flow)
    end

    assert_receive {:sipper_call, ^call, {:ending, :media_failed}}
    assert_receive {:sipper_call, ^call, {:ended, :media_failed, :no_request}}, 300
    :ok = Task.await(task)
    refute_receive {:request, _}, 150
    assert {:error, %{kind: :stale_handle}} = Sipper.hangup(call)
    assert :ok = Sipper.close(ua)
  end

  test "termination intent returns before endpoint preparation" do
    {ua, call, peer, invite} = dial([])
    endpoint = :sys.get_state(ua).endpoint
    :ok = :sys.suspend(endpoint)

    task =
      Task.async(fn ->
        Process.sleep(450)
        :sys.resume(endpoint)
      end)

    start = System.monotonic_time(:millisecond)
    assert :ok = Sipper.media_failed(call)
    assert :ok = Sipper.hangup(call)
    assert System.monotonic_time(:millisecond) - start < 200
    assert_receive {:sipper_call, ^call, {:ending, :media_failed}}
    :ok = Task.await(task)
    :ok = Peer.send_message(peer, response(invite, 486, "Busy Here"))
    assert_receive {:sipper_call, ^call, {:ended, :media_failed, :final_acked}}, 1000
    assert :ok = Sipper.close(ua)
  end

  test "monitor pins the call account even after close" do
    {ua, call, peer, invite} = dial([])
    monitor = Sipper.monitor(call)
    :ok = Peer.send_message(peer, response(invite, 486, "Busy Here"))
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 1000
    assert :ok = Sipper.close(ua)
    assert_receive {:DOWN, ^monitor, :process, ^ua, _}
    again = Sipper.monitor(call)
    assert_receive {:DOWN, ^again, :process, ^ua, :noproc}
    assert {:error, %{kind: :stale_handle}} = Sipper.media_failed(call)
  end

  test "media failure before 1xx is owner-only and survives repeated hangup" do
    {ua, call, peer, invite} = dial([])
    child = Task.async(fn -> Sipper.media_failed(call) end)
    assert {:error, %{kind: :not_owner}} = Task.await(child)
    assert {:error, %{kind: :not_owner}} = Sipper.reject(call, make_ref(), :busy)
    assert {:error, %{kind: :expired_exchange}} = Sipper.answer(call, make_ref(), "answer")
    assert :ok = Sipper.media_failed(call)
    assert :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ending, :media_failed}}
    refute_receive {:request, %{method: "CANCEL"}}
    :ok = Peer.send_message(peer, response(invite, 180, "Ringing"))
    assert_receive {:request, %{method: "CANCEL"} = cancel}, 1000
    refute Message.get(cancel, "Reason")
    :ok = Peer.send_message(peer, response(cancel, 200, "OK"))
    :ok = Peer.send_message(peer, response(invite, 487, "Request Terminated"))
    assert_receive {:request, %{method: "ACK"}}, 1000
    assert_receive {:sipper_call, ^call, {:ended, :media_failed, :cancelled}}
    refute_receive {:sipper_call, ^call, _}
    assert :ok = Sipper.close(ua)
  end

  test "setup expiry waits for a provisional then CANCELs once and awaits INVITE 487" do
    {ua, call, peer, invite} = dial(setup_timeout: 150)
    assert_receive {:sipper_call, ^call, {:ending, :setup_timeout}}, 1_000
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
    refute_receive {:request, %{method: "CANCEL"}}, 50

    ringing = response(invite, 180, "Ringing")
    :ok = Peer.send_message(peer, ringing)
    assert_receive {:request, %{method: "CANCEL"} = cancel}, 1_000
    assert Message.top_via_branch(cancel) == Message.top_via_branch(invite)
    :ok = Peer.send_message(peer, response(cancel, 200, "OK"))
    :ok = Peer.send_message(peer, ringing)
    refute_receive {:sipper_call, ^call, _}, 100
    refute_receive {:request, %{method: "CANCEL"}}, 50

    :ok = Peer.send_message(peer, response(invite, 487, "Request Terminated"))
    assert_receive {:request, %{method: "ACK"} = ack}, 1_000
    assert Message.top_via_branch(ack) == Message.top_via_branch(invite)
    assert_receive {:sipper_call, ^call, {:ended, :setup_timeout, :cancelled}}, 1_000
    refute_receive {:sipper_call, ^call, _}, 100
    assert :ok = Sipper.close(ua)
  end

  test "a 200 crossing the ring deadline is ACKed and ended with BYE without connecting" do
    {ua, call, peer, invite} = dial(setup_timeout: 1_000, ring_timeout: 100)
    :ok = Peer.send_message(peer, response(invite, 180, "Ringing"))
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 1_000
    assert_receive {:sipper_call, ^call, {:ending, :ring_timeout}}, 1_000
    assert_receive {:request, %{method: "CANCEL"} = cancel}, 1_000
    :ok = Peer.send_message(peer, response(cancel, 200, "OK"))

    accepted =
      invite
      |> response(200, "OK")
      |> Message.add("Contact", "<sip:600@127.0.0.1:#{peer.port}>")
      |> Message.set_body("answer", "application/sdp")

    :ok = Peer.send_message(peer, accepted)
    assert_receive {:request, %{method: "ACK"} = ack}, 1_000
    assert_receive {:request, %{method: "BYE"} = bye}, 1_000
    assert Message.top_via_branch(ack) != Message.top_via_branch(invite)
    :ok = Peer.send_message(peer, response(bye, 200, "OK"))
    assert_receive {:sipper_call, ^call, {:ended, :ring_timeout, {:bye, :confirmed, _}}}, 1_000

    :ok = Peer.send_message(peer, accepted)
    assert_receive {:request, ^ack}, 1_000
    refute_receive {:request, %{method: "BYE"}}, 100
    refute_receive {:sipper_call, ^call, _}, 100
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "the setup timer survives 183 and two ringing legs without restarting either timer" do
    {ua, call, peer, invite} = dial(setup_timeout: 750, ring_timeout: 2_000)
    setup = :sys.get_state(call.flow).deadlines.setup_timer
    assert is_reference(setup)
    :ok = Peer.send_message(peer, response(invite, 183, "Session Progress"))
    assert_receive {:sipper_call, ^call, {:progress, _, 183}}, 1_000
    assert is_nil(:sys.get_state(call.flow).deadlines.ring_timer)

    first = response(invite, 180, "Ringing")
    :ok = Peer.send_message(peer, first)
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 1_000
    ring = :sys.get_state(call.flow).deadlines.ring_timer
    assert is_reference(ring)

    second = Message.put_first(first, "To", Message.get(invite, "To") <> ";tag=second")
    :ok = Peer.send_message(peer, second)
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 1_000
    assert :sys.get_state(call.flow).deadlines.setup_timer == setup
    assert :sys.get_state(call.flow).deadlines.ring_timer == ring
    assert_receive {:sipper_call, ^call, {:ending, :setup_timeout}}, 1_000
    assert_receive {:request, %{method: "CANCEL"} = cancel}, 1_000
    :ok = Peer.send_message(peer, response(cancel, 200, "OK"))
    :ok = Peer.send_message(peer, response(invite, 487, "Request Terminated"))
    assert_receive {:sipper_call, ^call, {:ended, :setup_timeout, :cancelled}}, 1_000
    assert Process.read_timer(ring) == false
    refute_receive {:sipper_call, ^call, _}, 100
    assert :ok = Sipper.close(ua)
  end

  test "a hung up early call ACKs a final without a premature CANCEL" do
    {ua, call, peer, invite} = dial(setup_timeout: 1_000)
    assert :ok = Sipper.hangup(ua, call)
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}, 1_000
    :ok = Peer.send_message(peer, response(invite, 486, "Busy Here"))
    assert_receive {:request, %{method: "ACK"}}, 1_000
    assert_receive {:sipper_call, ^call, {:ended, :local, :final_acked}}, 1_000
    refute_receive {:request, %{method: "CANCEL"}}, 50
    refute_receive {:sipper_call, ^call, _}, 100
    assert :ok = Sipper.close(ua)
  end

  test "a late 401 after expiry is ACKed without retrying the ended operation" do
    variable = "SIPPER_TEST_CANCEL_#{System.unique_integer([:positive])}"
    System.put_env(variable, "fixture")
    on_exit(fn -> System.delete_env(variable) end)

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "lab",
        username: "600",
        service: "sip:127.0.0.1",
        source: {:env, variable}
      )

    {ua, call, peer, invite} = dial([setup_timeout: 150], [credential])
    assert_receive {:sipper_call, ^call, {:ending, :setup_timeout}}, 1_000

    challenge =
      invite
      |> response(401, "Unauthorized")
      |> Message.add("WWW-Authenticate", ~s(Digest realm="lab", nonce="abc", qop="auth"))

    :ok = Peer.send_message(peer, challenge)
    assert_receive {:request, %{method: "ACK"}}, 1_000
    assert_receive {:sipper_call, ^call, {:ended, :setup_timeout, :final_acked}}, 1_000
    assert Enum.count(Peer.requests(peer), &(&1.method == "INVITE")) == 1
    assert :ok = Sipper.close(ua)
  end

  test "CANCEL 200 without an INVITE final stays unconfirmed at the cancellation bound" do
    {ua, call, peer, invite} = dial(ring_timeout: 100)
    :ok = Peer.send_message(peer, response(invite, 180, "Ringing"))
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 1_000
    assert_receive {:sipper_call, ^call, {:ending, :ring_timeout}}, 1_000
    assert_receive {:request, %{method: "CANCEL"} = cancel}, 1_000
    :ok = Peer.send_message(peer, response(cancel, 200, "OK"))
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 100

    %{cancel_timer: timer} = :sys.get_state(call.flow)
    assert Process.read_timer(timer) in 29_000..32_000
    send(call.flow, {:timeout, make_ref(), :cancel_bound})
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
    send(call.flow, {:timeout, timer, :cancel_bound})

    assert_receive {:sipper_call, ^call,
                    {:ended, :ring_timeout, {:unconfirmed, %Sipper.Error{stage: :cancel}}}},
                   1_000

    refute_receive {:sipper_call, ^call, _}, 100
    assert :ok = Sipper.close(ua)
  end

  test "account loss after ringing emits only one ending and retires the flow" do
    {ua, call, peer, invite} = dial([])
    :ok = Peer.send_message(peer, response(invite, 180, "Ringing"))
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 1_000
    ref = Process.monitor(call.flow)
    Process.unlink(ua)
    Process.exit(ua, :kill)
    refute_receive {:sipper_call, ^call, {:ending, _}}, 100
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 100
    assert_receive {:DOWN, ^ref, :process, _, :normal}, 500
  end

  test "account loss after CANCEL preserves the user cause and retires the flow" do
    {ua, call, peer, invite} = dial([])
    :ok = Peer.send_message(peer, response(invite, 180, "Ringing"))
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 1_000
    ref = Process.monitor(call.flow)
    :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}
    assert_receive {:request, %{method: "CANCEL"}}, 1_000
    Process.unlink(ua)
    Process.exit(ua, :kill)
    assert_receive {:DOWN, ^ref, :process, _, :normal}, 500
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
  end

  test "account loss with a pending BYE retains the local hangup" do
    {ua, call, peer, invite} = dial([])

    final =
      response(invite, 200, "OK")
      |> Message.add("Contact", "<sip:600@127.0.0.1:#{peer.port}>")
      |> Message.set_body("answer", "application/sdp")

    :ok = Peer.send_message(peer, final)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 1_000
    :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}
    assert_receive {:request, %{method: "BYE"}}, 1_000
    ref = Process.monitor(call.flow)
    Process.unlink(ua)
    Process.exit(ua, :kill)
    assert_receive {:DOWN, ^ref, :process, _, :normal}, 500
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
  end

  test "loss of the account cannot reopen an ended call" do
    {ua, call, peer, invite} = dial([])
    ref = Process.monitor(call.flow)
    :ok = Peer.send_message(peer, response(invite, 486, "Busy Here"))
    assert_receive {:sipper_call, ^call, {:ending, cause}}, 1_000
    assert_receive {:sipper_call, ^call, {:ended, ^cause, _}}, 1_000
    assert :ok = Sipper.close(ua)
    refute_receive {:sipper_call, ^call, _}, 50
    assert_receive {:DOWN, ^ref, :process, _, :normal}, 500
  end

  @spec dial(keyword(), [Sipper.Credential.t()]) ::
          {pid(), Sipper.Call.t(), Peer.t(), Message.t()}
  defp dial(opts, credentials \\ []) do
    owner = self()

    peer =
      Peer.start(fn request ->
        send(owner, {:request, request})
        nil
      end)

    account = [
      aor: "sip:600@127.0.0.1",
      next_hop: {peer.ip, peer.port},
      profile: :loopback_lab,
      credentials: credentials
    ]

    {:ok, ua} = Sipper.start_link(account: account)
    {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", [offer: "offer"] ++ opts)
    assert_receive {:request, %{method: "INVITE"} = invite}, 1_000
    {ua, call, peer, invite}
  end

  @spec response(Message.t(), pos_integer(), binary()) :: Message.t()
  defp response(request, status, reason) do
    to = Message.get(request, "To")
    tagged = if String.contains?(to, "tag="), do: to, else: to <> ";tag=remote"
    request |> Message.response(status, reason) |> Message.put_first("To", tagged)
  end
end
