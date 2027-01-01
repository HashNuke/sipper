defmodule Sipper.Integration.AsteriskManagedTest do
  @moduledoc """
  Opt-in managed-client interoperability against the shared Asterisk fixture.

  Run through `scripts/asterisk test test/integration/asterisk_managed_test.exs`.
  """

  use ExUnit.Case, async: false

  alias Sipper.Call

  @moduletag :asterisk

  @behaviour Sipper.CredentialResolver
  @impl true
  @spec fetch_password(binary()) :: {:ok, binary()} | :error
  def fetch_password("leased"), do: System.fetch_env("SIPPER_ASTERISK_PASSWORD")

  test "opt-in cleartext MD5 registers and removes a direct UDP binding" do
    config = Keyword.merge(account(env()), profile: :digest_md5_unencrypted, transport: :udp)
    {:ok, ua} = Sipper.start_link(account: config)
    {:ok, binding} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^binding, {:registered, _}}, 5000
    assert :ok = Sipper.unregister(binding)
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 5000
    assert :ok = Sipper.close(ua)
  end

  test "an application resolver authenticates registration and removal" do
    config = account(env())
    [credential] = Keyword.fetch!(config, :credentials)
    managed = %{credential | source: {:resolver, __MODULE__, "leased"}}
    assert Sipper.Credential.valid?(managed)
    {:ok, ua} = Sipper.start_link(account: Keyword.put(config, :credentials, [managed]))
    {:ok, binding} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^binding, {:registered, _}}, 5000
    assert :ok = Sipper.unregister(binding)
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 5000
    assert :ok = Sipper.close(ua)
  end

  @tag :trunk_submit
  test "withdrawal after 601 rings cancels the admitted attempt" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    uri = target(env, "601")
    opts = [offer: pcmu_offer(1, 40_000)]
    attempt = Sipper.prepare_call(ua)
    {:ok, call} = Sipper.submit_call(attempt, uri, opts, 3000)
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 5000
    result = Sipper.withdraw(attempt)
    assert_receive {:sipper_call, ^call, {:ending, :local}}, 1000
    assert_receive {:sipper_call, ^call, {:ended, :local, :cancelled}}, 3000
    ref = Sipper.correlation(attempt)
    assert ref == Sipper.correlation(call)
    assert {:error, %Sipper.Error{kind: :admission_unknown, correlation: ^ref}} = result
    refute_received {:sipper_call, ^call, {:connected, _}}
    refute_received {:sipper_call, ^call, {:ended, _, _}}
  end

  @tag :trunk_answer
  test "602 originates a trunk call, ACKs the answer and sends BYE" do
    env = env()
    {:ok, inbound} = Sipper.start_link(account: account(env))
    peer = {{127, 0, 0, 1}, String.to_integer(env.port)}

    assert {:ok, _} =
             Sipper.listen(inbound, self(),
               peers: [{{127, 0, 0, 2}, 5060}, peer],
               entry_limit: 1000,
               decision_timeout: 1200
             )

    {:ok, b} = Sipper.register(inbound)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 5000
    {:ok, outbound} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(outbound, target(env, "602"), offer: pcmu_offer(1, 40_000))

    try do
      assert_receive {:sipper_incoming, i, %{peer: ^peer}}, 3000
      assert :ok = Sipper.ring(i)
      assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 2000
      assert :ok = Sipper.assign(i, self())
      assert_receive {:sipper_invitation, ^i, :assigned}
      assert :ok = Sipper.accept(i, pcmu_offer(2, 40_002))
      assert_receive {:sipper_invitation, ^i, :accepted}, 2500
      assert_receive {:sipper_invitation, ^i, :connected}, 2000
      assert_receive {:sipper_call, ^call, {:connected, _}}, 2000
      assert :ok = Sipper.hangup(call)
      assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 2000
      assert_receive {:sipper_invitation, ^i, {:ended, :remote, :remote_bye}}, 3000
    after
      :ok = Sipper.unregister(b)
      assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 2000
    end
  end

  @tag :trunk_decline
  test "602 originates a fresh INVITE to the dispatcher and observes busy" do
    env = env()
    {:ok, inbound} = Sipper.start_link(account: account(env))
    peer = {{127, 0, 0, 1}, String.to_integer(env.port)}

    assert {:ok, _} = Sipper.listen(inbound, self(), peer, [])

    {:ok, b} = Sipper.register(inbound)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 5000
    {:ok, outbound} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(outbound, target(env, "602"), offer: pcmu_offer(1, 40_000))

    try do
      assert_receive {:sipper_incoming, invitation,
                      %{peer: ^peer, offer: {"application/sdp", body}}},
                     3000

      assert body != ""
      assert :ok = Sipper.ring(invitation)
      assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 2000
      assert :ok = Sipper.decline(invitation, :busy)
      assert_receive {:sipper_invitation, ^invitation, {:ended, :busy, :final_sent}}, 1000

      assert_receive {:sipper_call, ^call, {:ended, {:failed, %{status: 486}}, :final_acked}},
                     3000
    after
      :ok = Sipper.unregister(b)
      assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 2000
    end
  end

  test "a Digest retry over 1300 bytes stops after the unsigned OPTIONS" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    socket = :sys.get_state(:sys.get_state(ua).endpoint).socket
    uri = target(env, "600") <> ";pad=" <> String.duplicate("a", 390)
    assert {:ok, probe} = Sipper.options(ua, uri)

    assert_receive {:sipper_options, ^probe,
                    {:error, %Sipper.Error{kind: :limit, stage: :options}}},
                   3_000

    assert {:ok, [send_cnt: 1]} = :inet.getstat(socket, [:send_cnt])
    assert :ok = Sipper.close(ua)
  end

  test "a refused TCP connection advances to the leased UDP peer" do
    env = env()
    {:ok, listener} = :gen_tcp.listen(0, [:binary, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(listener)
    :ok = :gen_tcp.close(listener)

    host = "proxy.example.test"
    {:ok, ip} = :inet.parse_address(String.to_charlist(env.host))

    {:ok, zone} =
      Sipper.Test.DNS.start_link(%{
        {host, :naptr} => [
          {:naptr, 1, 1, "s", "SIP+D2T", "", "_sip._tcp." <> host},
          {:naptr, 1, 2, "s", "SIP+D2U", "", "_sip._udp." <> host}
        ],
        {"_sip._tcp." <> host, :srv} => [{:srv, 0, 1, port, "closed.example.test"}],
        {"_sip._udp." <> host, :srv} => [
          {:srv, 0, 1, String.to_integer(env.port), "lab.example.test"}
        ],
        {"closed.example.test", :a} => [{:a, {127, 0, 0, 1}}],
        {"lab.example.test", :a} => [{:a, ip}]
      })

    resolver = Sipper.Discovery.DNS.resolver(nameservers: [Sipper.Test.DNS.address(zone)])

    options =
      env
      |> account()
      |> Keyword.delete(:next_hop)
      |> Keyword.merge(routing: :rfc3263, outbound_proxy: "sip:" <> host)

    {:ok, ua} = Sipper.Account.start_link([account: options, observer: self()], resolver)
    assert {:ok, probe} = Sipper.options(ua, target(env, "600"))
    correlation = Sipper.Probe.correlation(probe)
    assert_receive {:route, ^correlation, :tcp, 1}, 1_000
    assert_receive {:route, ^correlation, :udp, 2}, 1_000
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    assert :ok = Sipper.close(ua)
  end

  test "an OPTIONS queued at the endpoint cannot write after its operation deadline" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    uri = target(env, "600")
    assert {:ok, first} = Sipper.options(ua, uri)
    assert_receive {:sipper_options, ^first, {:ok, 200}}, 3_000

    endpoint = :sys.get_state(ua).endpoint
    socket = :sys.get_state(endpoint).socket
    {:ok, [send_cnt: before]} = :inet.getstat(socket, [:send_cnt])
    assert before > 0
    :ok = :sys.suspend(endpoint)

    probe =
      try do
        {:ok, probe} = Sipper.options(ua, uri, timeout_ms: 100)

        assert_receive {:sipper_options, ^probe,
                        {:error, %Sipper.Error{kind: :options_deadline}}},
                       500

        probe
      after
        :ok = :sys.resume(endpoint)
      end

    _ = Sipper.Endpoint.local_port(endpoint)
    refute_receive {:sipper_options, ^probe, _duplicate}, 50

    {:ok, [send_cnt: sent]} = :inet.getstat(socket, [:send_cnt])
    assert sent == before
    assert :ok = Sipper.close(ua)
  end

  test "managed discovery starts without a resolver override and reaches the numeric lab peer" do
    env = env()
    options = env |> account() |> Keyword.delete(:next_hop) |> Keyword.put(:routing, :rfc3263)
    assert {:ok, ua} = Sipper.start_link(account: options)
    assert {:ok, probe} = Sipper.options(ua, target(env, "600"))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    assert :ok = Sipper.close(ua)
  end

  test "a named direct proxy uses the pinned lab socket for OPTIONS" do
    env = env()
    options = Keyword.put(account(env), :outbound_proxy, "sip:edge.example.test")
    assert {:ok, ua} = Sipper.start_link(account: options)
    assert {:ok, probe} = Sipper.options(ua, target(env, "600"))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    assert :ok = Sipper.close(ua)
  end

  test "closing a challenged OPTIONS account retires its credential holder" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    state = :sys.get_state(ua)
    holder = state.holder
    ref = Process.monitor(holder)
    assert {:ok, probe} = Sipper.options(ua, target(env, "600"))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    socket = :sys.get_state(state.endpoint).socket
    assert {:ok, [send_cnt: sent]} = :inet.getstat(socket, [:send_cnt])
    assert sent >= 2
    assert :ok = Sipper.close(ua)
    assert_receive {:DOWN, ^ref, :process, ^holder, :normal}, 500
  end

  test "managed 600 refuses ambiguous call options without sending an INVITE" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    socket = :sys.get_state(:sys.get_state(ua).endpoint).socket
    offer = pcmu_offer(1, 40_000)

    for opts <- [[offer: offer, offer: offer], [offer: offer, content_type: "application/sdp\n"]] do
      assert {:error, %Sipper.Error{kind: :invalid_option, stage: :admit}} =
               Sipper.call(ua, target(env, "600"), opts)
    end

    assert {:ok, [send_cnt: 0]} = :inet.getstat(socket, [:send_cnt])
    assert :ok = Sipper.close(ua)
  end

  test "managed OPTIONS completes with 200" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))

    assert {:ok, probe} = Sipper.options(ua, target(env, "600"))

    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
  end

  test "600 drain reports a lost local BYE write after connection" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
    assert_receive {:sipper_call, ^call, {:connected, _}}, 5000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    ep = :sys.get_state(ua).endpoint
    :gen_udp.close(:sys.get_state(ep).socket)
    result = Sipper.close(ua, 1500)
    assert_receive {:sipper_call, ^call, {:ended, :closing, {:unconfirmed, %{stage: :bye}}}}
    assert {:error, %{kind: :drain_incomplete}} = result
  end

  test "600 accepts media failure during a stalled OPTIONS dispatch" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
    assert_receive {:sipper_call, ^call, {:connected, _}}, 5000
    ep = :sys.get_state(ua).endpoint
    :sys.suspend(ep)
    {:ok, probe} = Sipper.options(ua, target(env, "600"))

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
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 5000
    assert_receive {:sipper_call, ^call, {:ended, :media_failed, {:bye, :confirmed, _}}}, 5000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  for {ext, cleanup} <- [{"600", :bye}, {"601", :cancelled}] do
    @ext ext
    @cleanup cleanup
    test "managed #{@ext} releases signaling after application media failure" do
      env = env()
      {:ok, ua} = Sipper.start_link(account: account(env))
      {:ok, call} = Sipper.call(ua, target(env, @ext), offer: pcmu_offer(1, 40_000))

      if @cleanup == :bye do
        assert_receive {:sipper_call, ^call, {:connected, _}}, 5000
      else
        assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 5000
      end

      assert :ok = Sipper.media_failed(call)
      assert_receive {:sipper_call, ^call, {:ending, :media_failed}}, 1000
      assert_receive {:sipper_call, ^call, {:ended, :media_failed, cleanup}}, 5000

      case @cleanup do
        :bye ->
          assert {:bye, :confirmed, _} = cleanup
          :ok = Sipper.TestInviteTimers.expire_accepted(ua)

        :cancelled ->
          assert cleanup == :cancelled
      end

      assert :ok = Sipper.close(ua)
    end
  end

  test "a TCP-only proxy cannot send UDP to the pinned Asterisk account" do
    env = env()
    config = Keyword.put(account(env), :outbound_proxy, "sip:proxy.test;transport=tcp")
    {:ok, ua} = Sipper.start_link(account: config)
    socket = :sys.get_state(:sys.get_state(ua).endpoint).socket
    result = Sipper.options(ua, target(env, "600"))
    if match?({:ok, _}, result), do: assert_receive({:sipper_options, _, _}, 3000)
    assert {:ok, [send_cnt: 0]} = :inet.getstat(socket, [:send_cnt])
    assert {:error, %Sipper.Error{kind: :invalid_option, stage: :admit}} = result
    :ok = Sipper.close(ua)
  end

  test "600 starts while the account credential holder is paused", _ctx do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    %{holder: holder, endpoint: endpoint} = :sys.get_state(ua)
    socket = :sys.get_state(endpoint).socket
    parent = self()
    :ok = :sys.suspend(holder)

    owner =
      spawn_link(fn ->
        result = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
        send(parent, {:admitted, result})

        receive do
          {:sipper_call, call, {:connected, _}} ->
            send(parent, :connected)
            :ok = Sipper.hangup(call)

            receive do
              {:sipper_call, ^call, {:ended, :local, cleanup}} -> send(parent, {:ended, cleanup})
            end
        end
      end)

    on_exit(fn -> Process.exit(owner, :kill) end)

    try do
      assert Enum.any?(1..50, fn _ ->
               Process.sleep(5)
               {:ok, [send_cnt: count]} = :inet.getstat(socket, [:send_cnt])
               count > 0
             end),
             "expected an unsigned INVITE before credential resolution"

      assert_receive {:admitted, {:ok, %Call{}}}, 250
    after
      :ok = :sys.resume(holder)
    end

    assert_receive :connected, 5000
    assert_receive {:ended, {:bye, :confirmed, _}}, 5000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  test "missing signing material preserves the OPTIONS challenge" do
    env = env()

    config =
      Keyword.update!(account(env), :credentials, fn [credential] ->
        [
          %{
            credential
            | source: {:env, "SIPPER_TEST_ABSENT_#{System.unique_integer([:positive])}"}
          }
        ]
      end)

    {:ok, ua} = Sipper.start_link(account: config)
    {:ok, probe} = Sipper.options(ua, target(env, "600"))

    assert_receive {:sipper_options, ^probe,
                    {:error, %{kind: :auth_unavailable, stage: :authenticate, status: 401}}},
                   2000

    :ok = Sipper.close(ua)
  end

  test "standard account refuses the lab-only Digest algorithm for OPTIONS" do
    env = env()
    config = Keyword.delete(account(env), :profile)
    {:ok, ua} = Sipper.start_link(account: config)
    {:ok, probe} = Sipper.options(ua, target(env, "600"))
    assert_receive {:sipper_options, ^probe, {:error, %{kind: :auth_scope, status: 401}}}, 2000
    :ok = Sipper.close(ua)
  end

  test "standard account refuses the lab-only Digest algorithm for INVITE" do
    env = env()
    config = Keyword.delete(account(env), :profile)
    {:ok, ua} = Sipper.start_link(account: config)
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %{kind: :auth_scope, status: 401}}, :final_acked}},
                   2000

    :ok = Sipper.close(ua)
  end

  test "600 accepts an application MIME and offer pair" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    pair = {"application/sdp", pcmu_offer(1, 40_000)}
    assert {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pair)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 5000
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  test "600 resolves only the challenged realm" do
    env = env()
    config = account(env)
    [origin] = config[:credentials]
    other = %{origin | realm: "unrelated", source: {:env, "SIPPER_TEST_ABSENT_OTHER_REALM"}}
    {:ok, ua} = Sipper.start_link(account: Keyword.put(config, :credentials, [other, origin]))
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
    assert_receive {:sipper_call, ^call, {:connected, _}}, 5000
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5000
  end

  test "600 reports required authentication when disabled" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000), auth: :none)

    assert_receive {:sipper_call, ^call,
                    {:ended,
                     {:failed, %{kind: :auth_required, stage: :authenticate, status: 401}},
                     :final_acked}},
                   2000
  end

  test "600 negotiates a required local session timer after authentication" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))

    {:ok, call} =
      Sipper.call(ua, target(env, "600"),
        offer: pcmu_offer(1, 40_000),
        update: true,
        session_timer: [mode: :required, interval: 1800, min_se: 120, refresher: :local]
      )

    assert_receive {:sipper_call, ^call, {:connected, leg}}, 3000
    assert_receive {:sipper_call, ^call, {:session, :local, 1800, _}}, 1000
    invite = :sys.get_state(call.flow).invite
    assert Sipper.Message.get(invite, "Min-SE") == "120"
    assert "timer" in Sipper.Message.get_all(invite, "Require")

    for method <- ["UPDATE", "INVITE"] do
      {:ok, x} =
        if method == "UPDATE",
          do: Sipper.update(call, leg, offer: :none),
          else: Sipper.reoffer(call, pcmu_offer(2, 40_002))

      assert_receive {:sipper_call, ^call, {:change, ^leg, ^x, :committed}}, 3000
      assert_receive {:sipper_call, ^call, {:session, :local, 1800, _}}, 1000
      endpoint = :sys.get_state(ua).endpoint

      assert [request] =
               for(
                 {_, %{request: request}} <- :sys.get_state(endpoint).transactions,
                 request.method == method,
                 Sipper.Message.get(request, "CSeq") != Sipper.Message.get(invite, "CSeq"),
                 Sipper.Message.to_tag(request) == leg,
                 do: request
               )

      assert Sipper.Message.get(request, "Session-Expires") == "1800;refresher=uac"
      assert Sipper.Message.get(request, "Min-SE") == "120"
      assert "timer" in Sipper.Message.get_all(request, "Require")
    end

    assert :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 3000
    endpoint = :sys.get_state(ua).endpoint

    assert [bye] =
             for(
               {_, %{request: %{method: "BYE"} = req}} <- :sys.get_state(endpoint).transactions,
               do: req
             )

    assert Sipper.SessionTimer.tagged?(bye, "Supported")
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "600 answers an automatic session refresh at the negotiated midpoint" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))

    {:ok, call} =
      Sipper.call(ua, target(env, "600"),
        offer: pcmu_offer(1, 40_000),
        update: true,
        session_timer: [mode: :required, interval: 1800, min_se: 120, refresher: :local]
      )

    assert_receive {:sipper_call, ^call, {:session, :local, 1800, _}}, 3000
    :ok = Sipper.TestSessionClock.advance(call, 900_000)
    assert_receive {:sipper_call, ^call, {:session, :local, 1800, _}}, 3000
    endpoint = :sys.get_state(ua).endpoint

    assert [update] =
             for(
               {_, %{request: %{method: "UPDATE"} = request}} <-
                 :sys.get_state(endpoint).transactions,
               do: request
             )

    assert update.body == ""
    assert Sipper.Message.get(update, "Session-Expires") == "1800;refresher=uac"
    assert Sipper.Message.get(update, "Min-SE") == "120"
    refute_received {:sipper_call, ^call, {:change, _, _, _}}
    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 3000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  test "600 refreshes with the approved local offer when UPDATE is disabled" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    offer = pcmu_offer(1, 40_000)

    {:ok, call} =
      Sipper.call(ua, target(env, "600"),
        offer: offer,
        session_timer: [
          mode: :required,
          interval: 1800,
          refresher: :local,
          reuse_local_offer: true
        ]
      )

    assert_receive {:sipper_call, ^call, {:session, :local, 1800, _}}, 3000
    :ok = Sipper.TestSessionClock.advance(call, 900_000)
    assert_receive {:sipper_call, ^call, {:session, :local, 1800, _}}, 3000
    assert_receive {:sipper_call, ^call, {:change, _, _, :committed}}, 3000
    endpoint = :sys.get_state(ua).endpoint

    assert [^offer] =
             for(
               {_, %{reinvite: %Sipper.Dialog{}, request: request}} <-
                 :sys.get_state(endpoint).transactions,
               do: request.body
             )

    :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 3000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    :ok = Sipper.close(ua)
  end

  test "600 answers an enabled UPDATE and confirms a bodyless refresh" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000), update: true)
    assert_receive {:sipper_call, ^call, {:connected, leg}}, 3000
    assert {:ok, x} = Sipper.update(ua, call, leg, offer: pcmu_offer(2, 40_002))

    assert_receive {:sipper_call, ^call, {:answer, ^leg, ^x, :final, {"application/sdp", bytes}}},
                   2000

    assert byte_size(bytes) > 0
    assert_receive {:sipper_call, ^call, {:change, ^leg, ^x, :committed}}, 1000
    assert {:ok, y} = Sipper.update(ua, call, leg, offer: :none)
    assert_receive {:sipper_call, ^call, {:change, ^leg, ^y, :committed}}, 2000
    refute_received {:sipper_call, ^call, {:answer, _, ^y, _, _}}
    assert :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 3000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "a managed re-INVITE hands the Asterisk answer to its own exchange" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
    assert_receive {:sipper_call, ^call, {:connected, leg}}, 3000
    assert {:ok, exchange} = Sipper.reoffer(ua, call, pcmu_offer(2, 40_002))

    assert_receive {:sipper_call, ^call,
                    {:answer, ^leg, ^exchange, :final, {"application/sdp", bytes}}},
                   2000

    assert byte_size(bytes) > 0
    assert_receive {:sipper_call, ^call, {:change, ^leg, ^exchange, :committed}}, 1000
    assert :ok = Sipper.hangup(call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 3000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
  end

  test "managed INVITE 600 establishes and a re-INVITE commits" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))

    assert {:ok, %Call{} = call} =
             Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))

    assert_receive {:sipper_call, ^call, {:connected, _leg}}, 5_000

    assert {:ok, exchange} = Sipper.reoffer(ua, call, pcmu_offer(2, 40_002))
    assert_receive {:sipper_call, ^call, {:change, _leg, ^exchange, :committed}}, 5_000

    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5_000
  end

  test "managed 600 retains the flow after BYE until the accepted INVITE expires" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    endpoint = :sys.get_state(ua).endpoint
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
    monitor = Process.monitor(call.flow)
    assert_receive {:sipper_call, ^call, {:connected, _}}, 5_000
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5_000

    # Keep signed requests private. Use the accepted transaction, never
    # the challenged branch still waiting for Timer D.
    windows =
      for {key, %{tx: %{state: :accepted}, timer_refs: %{m: _}}} <-
            :sys.get_state(endpoint).transactions,
          do: key

    index = :sys.get_state(endpoint).routing.ack_keys
    assert map_size(index) == 1
    assert [key] = windows
    refute_receive {:DOWN, ^monitor, :process, _, _}, 100
    send(endpoint, {:timer, key, :m})
    assert :sys.get_state(endpoint).routing.ack_keys == %{}
    assert_receive {:DOWN, ^monitor, :process, _, :normal}, 1_000
    assert :ok = Sipper.close(ua)
  end

  @tag capture_log: true
  test "managed 600 drain survives a five-second endpoint stall before BYE" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
    assert_receive {:sipper_call, ^call, {:connected, _}}, 5000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    ep = :sys.get_state(ua).endpoint
    :sys.suspend(ep)

    peer =
      Task.async(fn ->
        Process.sleep(5150)
        if Process.alive?(ep), do: :sys.resume(ep)
      end)

    result = Sipper.close(ua, 6700)
    Task.await(peer, 6500)
    assert :ok = result
    assert_receive {:sipper_call, ^call, {:ended, :closing, {:bye, :confirmed, _}}}, 500
  end

  test "managed 600 reports the live ACK window past a one-second drain budget" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
    assert_receive {:sipper_call, ^call, {:connected, _}}, 5_000
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ending, :local}}, 5_000
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5_000

    ref = call.ref

    assert {:error, %Sipper.Error{kind: :drain_incomplete, stage: :drain, incomplete: [^ref]}} =
             Sipper.close(ua, 1_100)

    refute_receive {:sipper_call, ^call, {:ending, _}}
    refute_receive {:sipper_call, ^call, {:ended, _, _}}
  end

  test "managed 601 ring expiry completes CANCEL and ACKs the 487" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    endpoint = :sys.get_state(ua).endpoint

    assert {:ok, call} =
             Sipper.call(ua, target(env, "601"), offer: pcmu_offer(1, 40_000), ring_timeout: 150)

    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 5_000
    assert_receive {:sipper_call, ^call, {:ending, :ring_timeout}}, 2_000
    assert_receive {:sipper_call, ^call, {:ended, :ring_timeout, :cancelled}}, 3_000

    # Inspect only method, status and ACK presence. Never print signed packets.
    outcomes =
      for {_, %{tx: tx}} <- :sys.get_state(endpoint).transactions, tx.last_response != nil do
        {tx.method, tx.last_response.status, tx.last_ack != nil}
      end

    assert {"CANCEL", 200, false} in outcomes
    assert {"INVITE", 487, true} in outcomes
    # Asterisk can also send an earlier untagged 100 Trying.
    refute_receive {:sipper_call, ^call, {:connected, _}}, 50
    refute_receive {:sipper_call, ^call, {:ending, _}}, 50
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
    assert :ok = Sipper.close(ua)
  end

  test "managed 600 refuses hangup via a second account and keeps the dialog usable" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, other} = Sipper.start_link(account: [aor: "sip:other@127.0.0.1"])
    {:ok, call} = Sipper.call(ua, target(env, "600"), offer: pcmu_offer(1, 40_000))
    assert_receive {:sipper_call, ^call, {:connected, _}}, 5_000
    assert {:error, %Sipper.Error{kind: :stale_handle, stage: :bye}} = Sipper.hangup(other, call)
    assert {:ok, exchange} = Sipper.reoffer(ua, call, pcmu_offer(2, 40_002))
    assert_receive {:sipper_call, ^call, {:change, _, ^exchange, :committed}}, 5_000
    assert :ok = Sipper.hangup(ua, call)
    assert_receive {:sipper_call, ^call, {:ended, :local, {:bye, :confirmed, _}}}, 5_000
    :ok = Sipper.TestInviteTimers.expire_accepted(ua)
    assert :ok = Sipper.close(ua)
    assert :ok = Sipper.close(other)
  end

  test "managed 600 reports the INVITE size limit on the admitted handle without a write" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    socket = :sys.get_state(:sys.get_state(ua).endpoint).socket
    body = pcmu_offer(1, 40_000) <> "a=x-" <> String.duplicate("x", 1_300) <> "\r\n"

    {call, _logs} =
      ExUnit.CaptureLog.with_log(fn ->
        {:ok, call} = Sipper.call(ua, target(env, "600"), offer: body)
        ref = Process.monitor(call.flow)
        assert_receive {:DOWN, ^ref, :process, _, _}, 2_000
        call
      end)

    assert {:ok, [send_cnt: 0]} = :inet.getstat(socket, [:send_cnt])

    assert_receive {:sipper_call, ^call,
                    {:ended, {:failed, %Sipper.Error{kind: :limit, stage: :invite}}, :no_request}},
                   1_000

    assert :ok = Sipper.close(ua)
  end

  test "an implicit registrar retains the configured AOR service port" do
    config = account(env()) |> Keyword.delete(:registrar) |> Keyword.delete(:next_hop)
    {:ok, ua} = Sipper.start_link(account: config)
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 2000
    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 2000
    assert :ok = Sipper.close(ua)
  end

  test "a pinned IPv4 Asterisk hop receives REGISTER for a logical IPv6 registrar" do
    env = env()
    config = Keyword.put(account(env), :registrar, "sip:[::1]:5099")
    {:ok, ua} = Sipper.start_link(account: config)
    assert {:ok, binding} = Sipper.register(ua, auth: :none, expires: 60)
    assert_receive {:sipper_registration, ^binding, {:ended, {:failed, %{status: 401}}}}, 2000
    :ok = Sipper.close(ua)
  end

  test "an active Asterisk binding excludes a second registration" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, binding} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^binding, {:registered, _}}, 5000
    socket = :sys.get_state(:sys.get_state(ua).endpoint).socket
    {:ok, before} = :inet.getstat(socket, [:send_cnt])
    duplicate = Sipper.register(ua)
    {:ok, after_duplicate} = :inet.getstat(socket, [:send_cnt])
    assert :ok = Sipper.unregister(ua, binding)
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 5000
    assert {:error, %Sipper.Error{kind: :busy, stage: :admit}} = duplicate
    assert before == after_duplicate
    :ok = Sipper.close(ua)
  end

  test "managed REGISTER advances through authenticated refresh and targeted removal" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, initial}}, 5000
    :ok = Sipper.refresh(b)
    assert_receive {:sipper_registration, ^b, refresh}, 5000
    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, removal}}, 5000
    endpoint = :sys.get_state(ua).endpoint

    requests =
      for {_, %{request: %{method: "REGISTER"} = req}} <- :sys.get_state(endpoint).transactions do
        {seq, _} = Sipper.Message.cseq(req)

        {seq, Sipper.Message.call_id(req), Sipper.Message.top_via_branch(req),
         Sipper.Message.get(req, "Contact")}
      end

    assert :ok = Sipper.close(ua)
    assert Enum.sort(Enum.map(requests, &elem(&1, 0))) == Enum.to_list(1..6)
    assert length(Enum.uniq_by(requests, &elem(&1, 1))) == 1
    assert length(Enum.uniq_by(requests, &elem(&1, 2))) == 6
    assert length(Enum.uniq_by(requests, &elem(&1, 3))) == 1
    assert {:refreshed, info} = refresh
    assert info.generation == initial.generation + 1
    assert removal == :removed
  end

  test "account close consumes authenticated removal before releasing the binding" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 5000
    assert :ok = Sipper.close(ua, 3000)
    assert_received {:sipper_registration, ^b, {:ended, :removed}}
  end

  test "a percentage refresh uses the authenticated Asterisk grant" do
    {:ok, ua} = Sipper.start_link(account: account(env()))
    assert {:ok, b} = Sipper.register(ua, expires: 10, refresh: {:percent, 90})
    assert_receive {:sipper_registration, ^b, {:registered, initial}}, 3000
    assert initial.expires in 9..10
    assert_receive {:sipper_registration, ^b, {:refreshed, next}}, 9800
    first_sent = initial.expires_at_ms - initial.expires * 1000
    next_sent = next.expires_at_ms - next.expires * 1000
    assert_in_delta next_sent - first_sent, initial.expires * 900, 550
    assert :ok = Sipper.close(ua, 3000)
    assert_received {:sipper_registration, ^b, {:ended, :removed}}
  end

  test "automatic renewal replaces the Asterisk grant before expiry" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, b} = Sipper.register(ua, expires: 5, refresh: :auto)
    assert_receive {:sipper_registration, ^b, {:registered, initial}}, 3000
    assert_receive {:sipper_registration, ^b, {:refreshed, next}}, 4000
    assert next.generation == initial.generation + 1
    assert next.expires_at_ms > initial.expires_at_ms
    assert System.monotonic_time(:millisecond) < initial.expires_at_ms
    assert :ok = Sipper.close(ua, 3000)
    assert_received {:sipper_registration, ^b, {:ended, :removed}}
  end

  test "an unrenewed Asterisk grant expires with a single loss and terminal event" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, b} = Sipper.register(ua, expires: 3)
    assert_receive {:sipper_registration, ^b, {:registered, initial}}, 3000
    assert_receive {:sipper_registration, ^b, {:lost, :expired}}, 4000
    assert System.monotonic_time(:millisecond) >= initial.expires_at_ms
    assert_receive {:sipper_registration, ^b, {:ended, :expired}}, 500
    assert :ok = Sipper.close(ua, 1000)
    refute_received {:sipper_registration, ^b, _}
  end

  test "REGISTER reports the Asterisk challenge when authentication is disabled" do
    {:ok, ua} = Sipper.start_link(account: account(env()))
    {:ok, b} = Sipper.register(ua, auth: :none)
    assert_receive {:sipper_registration, ^b, {:ended, {:failed, error}}}, 3000
    assert %{kind: :auth_required, stage: :authenticate, status: 401} = error
    assert :ok = Sipper.close(ua)
  end

  test "REGISTER and removal resolve only the challenged Asterisk realm" do
    config = account(env())
    [origin] = config[:credentials]
    other = %{origin | realm: "unrelated", source: {:env, "SIPPER_TEST_ABSENT_OTHER_REALM"}}
    {:ok, ua} = Sipper.start_link(account: Keyword.put(config, :credentials, [other, origin]))
    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 3000
    :ok = Sipper.unregister(b)
    assert_receive {:sipper_registration, ^b, {:ended, :removed}}, 3000
    assert :ok = Sipper.close(ua)
  end

  test "managed registration grants and removes a contact" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))

    assert {:ok, binding} = Sipper.register(ua, expires: 60)

    assert_receive {:sipper_registration, ^binding, {:registered, info}}, 5_000
    assert info.expires > 0
    assert info.contact =~ "sip:#{env.user}@127.0.0.1:"

    assert :ok = Sipper.unregister(ua, binding)
    assert_receive {:sipper_registration, ^binding, {:ended, :removed}}, 5_000
  end

  test "managed 601 account shutdown during ringing retires one flow with one terminal pair" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, call} = Sipper.call(ua, target(env, "601"), offer: pcmu_offer(1, 40_000))
    assert_receive {:sipper_call, ^call, {:progress, _, 180}}, 5_000
    flow = Process.monitor(call.flow)
    assert :ok = Sipper.close(ua)
    assert_receive {:sipper_call, ^call, {:ending, cause}}, 1_000
    assert_receive {:sipper_call, ^call, {:ended, ^cause, _}}, 1_000
    refute_receive {:sipper_call, ^call, {:ending, _}}, 50
    refute_receive {:sipper_call, ^call, {:ended, _, _}}, 50
    assert_receive {:DOWN, ^flow, :process, _, :normal}, 500
  end

  test "a leased UDP account refuses SIPS TCP without sending to the fixed hop" do
    env = env()
    {:ok, ua} = Sipper.start_link(account: account(env))
    {:ok, probe} = Sipper.options(ua, target(env, "600"))
    assert_receive {:sipper_options, ^probe, {:ok, 200}}, 3_000
    socket = :sys.get_state(:sys.get_state(ua).endpoint).socket
    assert {:ok, [send_cnt: before]} = :inet.getstat(socket, [:send_cnt])
    assert before > 0

    uri = "sips:600@voice.example.test;transport=tcp"
    result = Sipper.options(ua, uri)
    assert {:ok, [send_cnt: ^before]} = :inet.getstat(socket, [:send_cnt])
    assert {:error, %Sipper.Error{kind: :secure_route_required, stage: :admit}} = result
    assert :ok = Sipper.close(ua)
  end

  defp account(env) do
    {:ok, ip} = :inet.parse_address(String.to_charlist(env.host))

    credential =
      Sipper.Credential.new!(
        scope: :origin,
        realm: "asterisk",
        service: "sip:#{env.host}:#{env.port}",
        username: env.user,
        source: {:env, "SIPPER_ASTERISK_PASSWORD"}
      )

    [
      aor: "sip:#{env.user}@#{env.host}:#{env.port}",
      registrar: "sip:#{env.host}:#{env.port}",
      next_hop: {ip, String.to_integer(env.port)},
      profile: :loopback_lab,
      credentials: [credential]
    ]
  end

  defp pcmu_offer(version, port) do
    "v=0\r\n" <>
      "o=sipper #{version} #{version} IN IP4 127.0.0.1\r\n" <>
      "s=Sipper test\r\n" <>
      "c=IN IP4 127.0.0.1\r\n" <>
      "t=0 0\r\n" <>
      "m=audio #{port} RTP/AVP 0\r\n" <>
      "a=rtpmap:0 PCMU/8000\r\n"
  end

  defp target(env, extension), do: "sip:#{extension}@#{env.host}:#{env.port}"

  defp env do
    %{
      host: System.fetch_env!("SIPPER_ASTERISK_HOST"),
      port: System.fetch_env!("SIPPER_ASTERISK_PORT"),
      user: System.fetch_env!("SIPPER_ASTERISK_USER"),
      password: System.fetch_env!("SIPPER_ASTERISK_PASSWORD")
    }
  end
end
