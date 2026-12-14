defmodule Sipper.Protocol.BindingIdentityTest do
  use ExUnit.Case, async: false
  alias Sipper.Message
  alias Sipper.TestLoopbackPeer, as: Peer
  @instance "urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab"

  for {mode, change, expected} <- [
        {:ordinary, :wrong_aor, :protocol},
        {:outbound, :wrong_aor, :active},
        {:ordinary, :other_flow, :binding_missing},
        {:outbound, :uppercase, :active},
        {:outbound, :relocated, :active},
        {:outbound, "0", :protocol},
        {:outbound, "2147483648", :protocol},
        {:outbound, "\"1\"", :protocol},
        {:ordinary, :trailing, :protocol},
        {:ordinary, :bad_tag, :protocol},
        {:outbound, {:urn, @instance <> "?=lookup"}, :active},
        {:outbound, {:urn, @instance <> "?+lookup"}, :active},
        {:outbound, {:urn, @instance <> "?+lookup?="}, :protocol},
        {:outbound, {:urn, @instance <> "?+lookup?=/site"}, :protocol},
        {:outbound, {:urn, @instance <> "?+lookup?=site"}, :active},
        {:outbound, {:urn, @instance <> "#section"}, :protocol},
        {:outbound, {:urn, "urn:uuid:bad"}, :protocol},
        {:outbound, {:urn, "https://edge.example.test"}, :protocol},
        {:ordinary, :foreign, :active},
        {:ordinary, :http, :active},
        {:ordinary, :password, :active}
      ],
      operation <- [:grant, :remove] do
    @tag mode: mode, change: change, expected: expected, operation: operation
    test "#{mode} #{operation} with #{inspect(change)}", ctx do
      peer =
        Peer.start(fn req ->
          cond do
            ctx.operation == :remove and Message.get(req, "Expires") != "0" ->
              response(req, :same)

            ctx.mode == :outbound and ctx.change == :wrong_aor ->
              {:replies, [response(req, :wrong_aor), response(req, :same)]}

            true ->
              response(req, ctx.change)
          end
        end)

      service = "sip:127.0.0.1:#{peer.port}"

      opts =
        if ctx.mode == :outbound,
          do: [outbound: [instance: @instance, flows: [{1, service}], mode: :required]],
          else: []

      {:ok, ua} =
        Sipper.start_link(account: [aor: "sip:600@127.0.0.1", registrar: service] ++ opts)

      {:ok, b} = Sipper.register(ua, opts)

      if ctx.mode == :outbound and (ctx.operation == :remove or ctx.expected == :active) do
        assert_receive {:sipper_registration, ^b, {:flow, 1, _, :up}}, 500
      end

      if ctx.mode == :outbound and ctx.operation == :grant and ctx.expected != :active do
        assert_receive {:sipper_registration, ^b, {:flow, 1, _, {:down, _}}}, 500
      end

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

        if ctx.change in [:foreign, :http, :password, :other_flow] do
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

  @spec negotiated_fields(Message.t(), [{binary(), binary()}]) :: [{binary(), binary()}]
  defp negotiated_fields(req, fields) do
    if Message.get(req, "Supported") == "path, outbound",
      do: [{"Require", "outbound"} | fields],
      else: fields
  end

  @spec response(Message.t(), atom() | binary() | {:urn, binary()}) :: Message.t()
  defp response(req, change) do
    field = contact(req, change)

    fields =
      if change in [:trailing, :wrong_aor, :bad_tag] and Message.get(req, "Expires") == "0",
        do: [],
        else: [{"Contact", field}, {"Expires", "60"}]

    fields =
      if Message.get(req, "Expires") == "0" and invalid_component?(change),
        do: List.keyreplace(fields, "Expires", 0, {"Expires", "0"}),
        else: fields

    res = Message.response(req, 200, "OK", negotiated_fields(req, fields))

    case change do
      :wrong_aor ->
        Message.put_first(res, "To", "<sip:601@127.0.0.1>;tag=foreign")

      :trailing ->
        Message.put_first(res, "To", "<sip:600@127.0.0.1> <sip:601@127.0.0.1>;tag=other")

      :bad_tag ->
        Message.put_first(res, "To", "<sip:600@127.0.0.1>;tag")

      _ ->
        res
    end
  end

  @spec invalid_component?(term()) :: boolean()
  defp invalid_component?({:urn, urn}), do: String.ends_with?(urn, ["?=", "?=/site", "#section"])
  defp invalid_component?(_), do: false

  @spec contact(Message.t(), atom() | binary() | {:urn, binary()}) :: binary()
  defp contact(req, kind) when kind in [:foreign, :password, :http] do
    siblings = siblings(kind)

    if Message.get(req, "Expires") == "0",
      do: siblings,
      else: siblings <> ", " <> Message.get(req, "Contact")
  end

  defp contact(req, change) do
    original = Message.get(req, "Contact")

    case change do
      :other_flow ->
        original <> ";+sip.instance=\"<#{@instance}>\";reg-id=1"

      :uppercase ->
        String.replace(original, @instance, String.upcase(@instance))

      :relocated ->
        String.replace(original, "sip:600@127.0.0.1", "sip:other@edge.example.test")

      {:urn, urn} ->
        String.replace(original, @instance, urn)

      raw when is_binary(raw) ->
        String.replace(original, "reg-id=1", "reg-id=" <> raw)

      _ ->
        original
    end
  end

  @spec siblings(:foreign | :password | :http) :: binary()
  defp siblings(:foreign), do: "<tel:+12025550123>, <mailto:other@example.test>"
  defp siblings(:password), do: "<sip:other:abc%20xyz@example.test>"
  defp siblings(:http), do: "<http://[2001:db8::1]/member>"
end
