defmodule Sipper.Protocol.BindingIdentityTest do
  use ExUnit.Case, async: false
  alias Sipper.Message
  alias Sipper.TestLoopbackPeer, as: Peer
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"

  for {mode, change, expected} <- [
        {:ordinary, :wrong_aor, :protocol},
        {:outbound, :wrong_aor, :protocol},
        {:ordinary, :other_flow, :binding_missing},
        {:outbound, :uppercase, :active},
        {:outbound, :relocated, :active},
        {:outbound, "0", :protocol},
        {:outbound, "2147483648", :protocol},
        {:outbound, "\"1\"", :protocol},
        {:ordinary, :foreign, :active}
      ],
      operation <- [:grant, :remove] do
    @tag mode: mode, change: change, expected: expected, operation: operation
    test "#{mode} #{operation} with #{inspect(change)}", ctx do
      peer =
        Peer.start(fn req ->
          if ctx.operation == :grant or Message.get(req, "Expires") == "0" do
            response(req, ctx.change)
          else
            response(req, :same)
          end
        end)

      service = "sip:127.0.0.1:#{peer.port}"
      {:ok, ua} = Sipper.start_link(account: [aor: "sip:600@127.0.0.1", registrar: service])

      opts =
        if ctx.mode == :outbound,
          do: [outbound: [instance: @instance, flows: [{1, service}], mode: :required]],
          else: []

      {:ok, b} = Sipper.register(ua, opts)

      if ctx.operation == :grant do
        assert_receive {:sipper_registration, ^b, event}, 500

        case ctx.expected do
          :active -> assert {:registered, %{expires: 60}} = event
          kind -> assert {:ended, {:failed, %{kind: ^kind}}} = event
        end
      else
        assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
        :ok = Sipper.unregister(b)
        assert_receive {:sipper_registration, ^b, {:ended, result}}, 500

        if ctx.change in [:foreign, :other_flow] do
          assert result == :removed
        else
          assert {:removal_unconfirmed, _} = result
        end
      end
    end
  end

  test "REGISTER keeps routing components on the request target and out of AOR fields" do
    peer = Peer.start(fn req -> response(req, :same) end)
    service = "sip:127.0.0.1:#{peer.port}"

    {:ok, ua} =
      Sipper.start_link(
        account: [aor: "sip:600@127.0.0.1:#{peer.port};transport=udp", registrar: service]
      )

    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, {:registered, _}}, 500
    [req] = Peer.requests(peer)
    assert req.request_uri == service
    assert Message.get(req, "To") == "<sip:600@127.0.0.1>"
    assert Message.get(req, "From") =~ "<sip:600@127.0.0.1>;tag="
  end

  @spec response(Message.t(), atom() | binary()) :: Message.t()
  defp response(req, change) do
    original = Message.get(req, "Contact")

    field =
      case change do
        :other_flow ->
          original <> ";+sip.instance=\"<#{@instance}>\";reg-id=1"

        :uppercase ->
          String.replace(original, @instance, String.upcase(@instance))

        :relocated ->
          String.replace(original, "sip:600@127.0.0.1", "sip:other@edge.example.test")

        :foreign ->
          siblings = "<tel:+12025550123>, <mailto:other@example.test>"
          if Message.get(req, "Expires") == "0", do: siblings, else: siblings <> ", " <> original

        raw when is_binary(raw) ->
          String.replace(original, "reg-id=1", "reg-id=" <> raw)

        _ ->
          original
      end

    res = Message.response(req, 200, "OK", [{"Contact", field}, {"Expires", "60"}])

    if change == :wrong_aor,
      do: Message.put_first(res, "To", "<sip:601@127.0.0.1>;tag=foreign"),
      else: res
  end
end
