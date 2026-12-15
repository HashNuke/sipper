defmodule Sipper.Protocol.BindingAuthTest do
  use ExUnit.Case, async: false
  alias Sipper.{Credential, Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer

  setup ctx do
    owner = self()

    peer =
      Peer.start(fn req ->
        send(owner, {:request, req})
        nil
      end)

    var = "SIPPER_TEST_BINDING_#{System.unique_integer([:positive])}"
    System.put_env(var, "fixture")
    on_exit(fn -> System.delete_env(var) end)
    service = "sip:127.0.0.1:#{peer.port}"

    origin =
      Credential.new!(
        scope: :origin,
        realm: "lab",
        username: ctx[:username] || "600",
        service: service,
        source: ctx[:source] || {:env, var}
      )

    proxy = %{origin | scope: :proxy, username: "edge"}

    config = [
      aor: "sip:private-binding-marker@127.0.0.1",
      registrar: service,
      credentials: [origin, proxy]
    ]

    config = if ctx[:proxy], do: Keyword.put(config, :outbound_proxy, service), else: config
    {:ok, ua} = Sipper.start_link(account: config)
    {:ok, b} = Sipper.register(ua, auth: ctx[:auth] || :account)
    assert_receive {:request, req}, 500
    %{peer: peer, ua: ua, b: b, req: req, var: var}
  end

  test "credential locators reject malformed names and hide application metadata" do
    opts = [
      scope: :origin,
      realm: "private-realm",
      username: "private-user",
      service: "sip:private-domain.test"
    ]

    for key <- [:username, :realm], bad <- ["a\r\nb", <<"name", 0>>, <<255>>] do
      input =
        opts |> Keyword.put(:source, {:resolver, __MODULE__, "active"}) |> Keyword.put(key, bad)

      assert {:error, :invalid_credential} = Credential.new(input)
    end

    for source <- [
          {:env, ""},
          {:resolver, __MODULE__, ""},
          {:resolver, MissingResolver, "id"},
          {:env, "NAME=VALUE"},
          {:env, <<"name", 0>>},
          {:resolver, String, "id"}
        ] do
      assert {:error, :invalid_credential} = Credential.new(Keyword.put(opts, :source, source))
    end

    refute inspect(
             Credential.new!(Keyword.put(opts, :source, {:resolver, __MODULE__, "private-id"}))
           ) =~ "private"
  end

  @behaviour Sipper.CredentialResolver
  @impl true
  @spec fetch_password(binary()) :: {:ok, binary() | :invalid} | :error
  def fetch_password("crash"), do: raise("private-resolver-failure")
  def fetch_password("invalid"), do: {:ok, :invalid}
  def fetch_password("missing"), do: :error
  def fetch_password("empty"), do: {:ok, ""}

  def fetch_password("blocked") do
    send(__MODULE__, {:resolver, self()})

    receive do
      :resume -> :error
    end
  end

  def fetch_password("active"), do: {:ok, "fixture"}

  @tag username: ~S(a"b)
  test "Digest quotes an embedded double quote in the managed username", ctx do
    challenge(ctx, ctx.req, 401, false)
    assert_receive {:request, signed}, 500
    assert Message.get(signed, "Authorization") =~ ~S(username="a\"b")
  end

  @tag source: {:resolver, __MODULE__, "active"}
  test "a resolver signs a matching registration challenge", ctx do
    challenge(ctx, ctx.req, 401, false)
    assert_receive {:request, signed}, 500
    assert Message.get(signed, "Authorization") =~ ~s(username="600")
    grant(ctx, signed)
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
  end

  for key <- ~w(crash empty missing blocked invalid) do
    @tag source: {:resolver, __MODULE__, key}, key: key
    test "resolver fails closed for #{key}", ctx do
      log =
        ExUnit.CaptureLog.capture_log(fn ->
          Process.register(self(), __MODULE__)
          challenge(ctx, ctx.req, 401, false)

          if ctx.key == "blocked" do
            assert_receive {:resolver, pid}, 500
            monitor = Process.monitor(pid)
            assert_receive {:DOWN, ^monitor, :process, ^pid, :killed}, 1400
          end

          assert_receive {:sipper_registration, _,
                          {:ended, {:failed, %Error{kind: :auth_unavailable}}}},
                         1600

          refute_receive {:request, _}, 80
        end)

      refute log =~ "private-resolver-failure"
    end
  end

  for {auth, kind} <- [account: :auth_scope, none: :auth_required] do
    @tag auth: auth, kind: kind
    test "unconfigured proxy with #{auth} authentication", ctx do
      challenge(ctx, ctx.req, 407, false)
      assert_receive {:sipper_registration, _, {:ended, {:failed, error}}}, 500
      assert %Error{kind: kind, stage: :authenticate, status: 407} = error
      assert kind == ctx.kind
      refute_receive {:request, _}, 80
    end
  end

  test "only credential descriptors reach the registration worker", ctx do
    assert Enum.all?(:sys.get_state(ctx.b.flow).credentials, &match?(%Credential{}, &1))
    System.delete_env(ctx.var)
    challenge(ctx, ctx.req, 401, false)

    assert_receive {:sipper_registration, _,
                    {:ended, {:failed, %Error{kind: :auth_unavailable}}}},
                   500

    refute_receive {:request, _}, 80
  end

  @tag proxy: true
  test "same-service proxy and origin challenges use distinct roles", ctx do
    challenge(ctx, ctx.req, 407, false)
    assert_receive {:request, proxied}, 500
    assert Message.get(proxied, "Proxy-Authorization") =~ ~s(username="edge")
    assert is_nil(Message.get(proxied, "Authorization"))
    challenge(ctx, proxied, 401, false)
    assert_receive {:request, signed}, 500
    assert Message.get(signed, "Authorization") =~ ~s(username="600")
    assert Message.get(signed, "Proxy-Authorization") =~ ~s(username="edge")
    grant(ctx, signed)
    assert_receive {:sipper_registration, _, {:registered, _}}, 500
    :ok = Sipper.unregister(ctx.b)
    assert_receive {:request, zero}, 500
    System.delete_env(ctx.var)
    challenge(ctx, zero, 401, false)

    assert_receive {:sipper_registration, _,
                    {:ended, {:removal_unconfirmed, %Error{kind: :auth_unavailable}}}},
                   500

    refute_receive {:request, _}, 80
  end

  for {stale, count, kind} <- [{true, 3, :auth_exhausted}, {false, 1, :auth_rejected}] do
    @tag stale: stale, count: count, kind: kind
    test "REGISTER reports #{kind} at the bounded challenge limit", ctx do
      last =
        Enum.reduce(1..ctx.count, ctx.req, fn n, req ->
          challenge(ctx, req, 401, n > 1)
          assert_receive {:request, signed}, 500
          assert Message.cseq(signed) == {n + 1, "REGISTER"}
          signed
        end)

      challenge(ctx, last, 401, ctx.stale)
      assert_receive {:sipper_registration, _, {:ended, {:failed, error}}}, 500
      assert %Error{kind: kind, stage: :authenticate, status: 401} = error
      assert kind == ctx.kind
      refute_receive {:request, _}, 80
    end
  end

  test "a 423 preserves the logical request challenge budget", ctx do
    last =
      Enum.reduce(1..3, ctx.req, fn n, req ->
        challenge(ctx, req, 401, n > 1)
        assert_receive {:request, signed}, 500
        signed
      end)

    Peer.send_message(
      ctx.peer,
      Message.response(last, 423, "Interval Too Brief", [{"Min-Expires", "90"}])
    )

    assert_receive {:request, retry}, 500
    assert Message.cseq(retry) == {5, "REGISTER"}
    challenge(ctx, retry, 401, true)

    assert_receive {:sipper_registration, _, {:ended, {:failed, %Error{kind: :auth_exhausted}}}},
                   500

    refute_receive {:request, _}, 80
  end

  test "an initial stale challenge followed by a fresh refusal ends the request", ctx do
    challenge(ctx, ctx.req, 401, true)
    assert_receive {:request, signed}, 500
    challenge(ctx, signed, 401, false)

    assert_receive {:sipper_registration, _, {:ended, {:failed, %Error{kind: :auth_rejected}}}},
                   500

    refute_receive {:request, _}, 80
  end

  for subject <- [:account, :endpoint, :snapshot] do
    @tag subject: subject
    test "#{subject} diagnostics hide the private identity and challenge", ctx do
      challenge(ctx, ctx.req, 401, false)
      assert_receive {:request, signed}, 500
      grant(ctx, signed)
      assert_receive {:sipper_registration, _, {:registered, info}}, 500
      assert info.contact =~ "private-binding-marker"

      output =
        case ctx.subject do
          :snapshot -> inspect(info, limit: :infinity)
          :account -> :erlang.term_to_binary(:sys.get_status(ctx.ua))
          :endpoint -> :erlang.term_to_binary(:sys.get_status(:sys.get_state(ctx.ua).endpoint))
        end

      for marker <- [
            "private-binding-marker",
            "private-nonce-marker",
            Message.get(signed, "Authorization")
          ] do
        hidden = :binary.match(output, marker) == :nomatch
        assert hidden
      end
    end
  end

  for mod <- [
        Sipper.Account,
        Sipper.Endpoint,
        Sipper.CredentialHolder,
        Sipper.BindingFlow,
        Sipper.CallFlow
      ] do
    @tag mod: mod
    test "#{inspect(mod)} suppresses OTP reason, state, message and log", ctx do
      marker = "private-status-canary"

      status = %{
        state: ctx.req,
        reason: {:error, marker},
        message: {:reply, marker},
        log: [{:in, marker}]
      }

      Code.ensure_loaded!(ctx.mod)
      assert function_exported?(ctx.mod, :format_status, 1)
      redacted = ctx.mod.format_status(status)
      assert Map.keys(redacted) == Map.keys(status)
      refute :erlang.term_to_binary(redacted) =~ marker
      refute :erlang.term_to_binary(redacted) =~ "private-binding-marker"
    end
  end

  @spec challenge(map(), Message.t(), 401 | 407, boolean()) :: :ok
  defp challenge(ctx, req, status, stale) do
    name = if status == 401, do: "WWW-Authenticate", else: "Proxy-Authenticate"
    {seq, _} = Message.cseq(req)

    field =
      ~s(Digest realm="lab", nonce="private-nonce-marker-#{seq}", algorithm=SHA-256, qop="auth", stale=#{stale})

    Peer.send_message(ctx.peer, Message.response(req, status, "Challenge", [{name, field}]))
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
