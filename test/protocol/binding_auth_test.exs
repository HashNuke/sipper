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
        username: "600",
        service: service,
        source: {:env, var}
      )

    proxy = %{origin | scope: :proxy, username: "edge"}
    config = [aor: "sip:600@127.0.0.1", registrar: service, credentials: [origin, proxy]]
    config = if ctx[:proxy], do: Keyword.put(config, :outbound_proxy, service), else: config
    {:ok, ua} = Sipper.start_link(account: config)
    {:ok, b} = Sipper.register(ua, auth: ctx[:auth] || :account)
    assert_receive {:request, req}, 500
    %{peer: peer, ua: ua, b: b, req: req, var: var}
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

  @spec challenge(map(), Message.t(), 401 | 407, boolean()) :: :ok
  defp challenge(ctx, req, status, stale) do
    name = if status == 401, do: "WWW-Authenticate", else: "Proxy-Authenticate"
    {seq, _} = Message.cseq(req)
    field = ~s(Digest realm="lab", nonce="n#{seq}", algorithm=SHA-256, qop="auth", stale=#{stale})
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
