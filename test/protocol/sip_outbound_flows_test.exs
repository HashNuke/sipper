defmodule Sipper.Protocol.SipOutboundFlowsTest do
  use ExUnit.Case, async: false
  alias Sipper.{Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"

  setup do
    peer =
      Peer.start(fn req ->
        Message.response(req, 200, "OK", [
          {"Require", "outbound"},
          {"Contact", Message.get(req, "Contact")},
          {"Expires", Message.get(req, "Expires")}
        ])
      end)

    service = "sip:127.0.0.1:#{peer.port}"
    policy = [instance: @instance, flows: [{1, service}], mode: :required]

    %{
      peer: peer,
      policy: policy,
      account: [aor: "sip:user@127.0.0.1", registrar: service, outbound: policy]
    }
  end

  for change <- [
        :unconfigured,
        :manual,
        :disable,
        :id,
        :instance,
        :mode,
        :empty,
        :duplicate,
        :unknown,
        :malformed
      ] do
    @tag change: change
    test "reject #{change} before sending a REGISTER", ctx do
      policy = ctx.policy

      {config, opts} =
        case ctx.change do
          :unconfigured ->
            {Keyword.delete(ctx.account, :outbound), [outbound: policy]}

          :manual ->
            {ctx.account, [refresh: :manual]}

          :disable ->
            {ctx.account, [outbound: nil]}

          :id ->
            {ctx.account, [outbound: Keyword.put(policy, :flows, [{2, ctx.account[:registrar]}])]}

          :instance ->
            {ctx.account,
             [
               outbound:
                 Keyword.put(policy, :instance, String.replace_suffix(@instance, "ab", "cd"))
             ]}

          :mode ->
            {ctx.account, [outbound: Keyword.put(policy, :mode, :preferred)]}

          :empty ->
            {Keyword.put(ctx.account, :outbound, Keyword.put(policy, :flows, [])), []}

          :duplicate ->
            {Keyword.put(ctx.account, :outbound, policy ++ [mode: :preferred]), []}

          :unknown ->
            {Keyword.put(ctx.account, :outbound, policy ++ [foo: true]), []}

          :malformed ->
            {Keyword.put(ctx.account, :outbound, Keyword.put(policy, :mode, :other)), []}
        end

      {:ok, ua} = Sipper.start_link(account: config)
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} = Sipper.register(ua, opts)
      _ = Peer.requests(ctx.peer)
      assert Peer.requests(ctx.peer) == []
      :ok = Sipper.close(ua)
    end
  end

  for choice <- [:inherit, :explicit] do
    @tag choice: choice
    test "#{choice} selects automatic renewal for the approved edge", ctx do
      {:ok, ua} = Sipper.start_link(account: ctx.account)
      opts = if ctx.choice == :inherit, do: [], else: [outbound: Enum.reverse(ctx.policy)]
      {:ok, b} = Sipper.register(ua, opts)
      assert_receive {:sipper_registration, ^b, {:registered, info}}, 500
      assert info.refresh == :auto
    end
  end

  for suffix <- [";x=%zz", ";x=bad value", ";=x", ";", "signed", "empty"] do
    @tag edge_hold: true, suffix: suffix
    test "refuse malformed account edge #{inspect(suffix)}", ctx do
      uri = ctx.account[:registrar]

      bad =
        case ctx.suffix do
          "signed" -> String.replace(uri, "127.0.0.1:", "127.0.0.1:+")
          "empty" -> String.replace(uri, "sip:", "sip:@")
          value -> uri <> value
        end

      account = put_in(ctx.account, [:outbound, :flows], [{1, bad}])
      {:ok, ua} = Sipper.start_link(account: account)
      assert {:error, %Error{stage: :admit, kind: :invalid_option}} = Sipper.register(ua)
      assert Peer.requests(ctx.peer) == []
      :ok = Sipper.close(ua)
    end
  end

  for source <- [:account, :command] do
    @tag edge_hold: true, source: source
    test "improper #{source} edge list preserves account", ctx do
      bad = Keyword.put(ctx.policy, :flows, [{1, ctx.account[:registrar]} | :tail])

      {account, opts} =
        if ctx.source == :account,
          do: {Keyword.put(ctx.account, :outbound, bad), []},
          else: {ctx.account, [outbound: bad]}

      {:ok, ua} = Sipper.start_link(account: account)
      assert {:error, %Error{stage: :admit, kind: :invalid_option}} = Sipper.register(ua, opts)
      assert Process.alive?(ua)
      :ok = Sipper.close(ua)
    end
  end
end
