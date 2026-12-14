defmodule Sipper.Protocol.BindingGrantTest do
  use ExUnit.Case, async: false

  alias Sipper.Message
  alias Sipper.TestLoopbackPeer, as: Peer

  test "a short Contact grant is reported" do
    {_ua, binding} =
      register(fn request ->
        Message.response(request, 200, "OK", [{"Contact", contact(request) <> ";expires=31"}])
      end)

    assert_receive {:sipper_registration, ^binding, {:registered, info}}, 2_000
    assert info.expires == 31
  end

  test "the matched Contact grant precedes a global Expires" do
    {_ua, binding} =
      register(fn request ->
        Message.response(request, 200, "OK", [
          {"Contact", contact(request) <> ";expires=31"},
          {"Expires", "60"}
        ])
      end)

    assert_receive {:sipper_registration, ^binding, {:registered, info}}, 2_000
    assert info.expires == 31
  end

  test "a foreign Contact cannot confirm this binding" do
    {_ua, binding} =
      register(fn request ->
        Message.response(request, 200, "OK", [
          {"Contact", "<sip:other@127.0.0.1:12345>;expires=600"}
        ])
      end)

    assert_receive {:sipper_registration, ^binding, {:ended, {:failed, error}}}, 2_000
    assert error.kind == :binding_missing
  end

  test "a failed refresh preserves the matched grant" do
    {ua, binding} =
      register(fn request ->
        if Message.cseq(request) == {1, "REGISTER"} do
          Message.response(request, 200, "OK", [{"Contact", contact(request) <> ";expires=60"}])
        end
      end)

    assert_receive {:sipper_registration, ^binding, {:registered, info}}, 2_000
    assert info.expires == 60
    assert :ok = Sipper.refresh(ua, binding)

    assert_receive {:sipper_registration, ^binding,
                    {:refresh_failed, %{kind: :timer_f}, snapshot}},
                   2_500

    assert snapshot.expires == info.expires
    assert snapshot.expires_at_ms == info.expires_at_ms
  end

  test "a positive grant cannot confirm removal" do
    {_, binding} =
      register(fn req ->
        Message.response(req, 200, "OK", [{"Contact", contact(req) <> ";expires=60"}])
      end)

    assert_receive {:sipper_registration, ^binding, {:registered, _}}, 500
    assert :ok = Sipper.unregister(binding)
    assert_receive {:sipper_registration, ^binding, {:ending, :remove}}, 500
    assert_receive {:sipper_registration, ^binding, event}, 500
    assert {:ended, {:removal_unconfirmed, %{stage: :remove}}} = event
  end

  for {contacts, globals, expected} <- [
        {[], ["60"], :binding_missing},
        {["{ours}"], [], :invalid_expiry},
        {["{ours}"], ["60", "60"], :invalid_expiry},
        {["{ours}"], ["-1"], :invalid_expiry},
        {["{ours}"], ["4294967296"], :invalid_expiry},
        {["{ours}"], ["0"], :binding_missing},
        {["{ours};expires=0"], ["60"], :binding_missing},
        {["{ours};expires=+60"], ["60"], :invalid_expiry},
        {["{ours};expires=4294967296"], ["60"], :invalid_expiry},
        {["{ours};expires=\"60\""], ["60"], :invalid_expiry},
        {["{ours};expires"], ["60"], :invalid_expiry},
        {["{ours};expires=30;Expires=30"], ["60"], :invalid_expiry},
        {["{ours}expires=12"], ["60"], :protocol},
        {["{ours};q=2;expires=12"], [], :protocol},
        {["<sip:other@example.test?invalid>, {ours};expires=10"], [], :protocol},
        {["<sip:other@example.test?subject=valid>, {ours};expires=10"], [], 10},
        {["<sip:a?b@example.test>, {ours};expires=10"], [], 10},
        {["*"], ["60"], :protocol},
        {["bad, {ours};expires=12"], [], :protocol},
        {["{ours};expires=12,"], [], :protocol},
        {["{ours};expires=12", "not-a-contact"], [], :protocol},
        {["{ours};expires=12", "{ours};expires=12"], [], :protocol},
        {["{ours};expires=12, {ours};expires=32"], [], :protocol},
        {["\"Other, user\" <sip:other@example.test>;expires=50, {ours};EXPIRES=11"], ["60"], 11},
        {["\"display;expires=3\" {ours};expires=10"], [], 10},
        {["<sip:other@example.test>;expires=50, {ours}"], ["25"], 25},
        {["{ours};extension=\"text;expires=5\";expires=30"], [], 30},
        {["{ours};expires=00032"], ["60"], 32}
      ] do
    @tag fields: contacts, globals: globals, expected: expected
    test "complete registration list #{inspect({contacts, globals})}", ctx do
      {_, b} =
        register(fn req ->
          fields =
            Enum.map(ctx.fields, &{"Contact", String.replace(&1, "{ours}", contact(req))})

          Message.response(req, 200, "OK", fields ++ Enum.map(ctx.globals, &{"Expires", &1}))
        end)

      assert_receive {:sipper_registration, ^b, event}, 1000
      expected = ctx.expected

      if is_integer(expected) do
        assert {:registered, %{expires: ^expected}} = event
      else
        assert {:ended, {:failed, %{kind: ^expected}}} = event
      end
    end
  end

  for {uri, expected} <- [
        {"sip:%41lice@127.0.0.1:5060", true},
        {"sip:alice@127.0.0.1:5060", false},
        {"sip:Alice@127.0.0.1", false},
        {"sip:Alice@127.0.0.1:5060;transport=udp", false},
        {"sip:Alice@127.0.0.1:5060;foo=1", true},
        {"sip:Alice@127.0.0.1:5060;user=phone", false},
        {"sip:Alice@127.0.0.1:5060?subject=x", false},
        {"sips:Alice@127.0.0.1:5060", false}
      ] do
    @tag uri: uri, expected: expected
    test "local Contact comparison #{uri}", ctx do
      assert Sipper.BindingGrant.matches?(ctx.uri, "sip:Alice@127.0.0.1:5060") == ctx.expected
    end
  end

  test "IPv6 Contact is bracketed and accepted across spelling changes" do
    ip = {0, 0, 0, 0, 0, 0, 0, 1}

    peer =
      Peer.start(
        fn req ->
          contact = String.replace(contact(req), "[::1]", "[0:0:0:0:0:0:0:1]")
          Message.response(req, 200, "OK", [{"Contact", contact <> ";expires=60"}])
        end,
        ip: ip
      )

    {:ok, ua} =
      Sipper.start_link(
        ip: ip,
        account: [aor: "sip:600@[::1]", registrar: "sip:[::1]:#{peer.port}"]
      )

    {:ok, b} = Sipper.register(ua)
    assert_receive {:sipper_registration, ^b, event}, 1000
    assert Message.get(hd(Peer.requests(peer)), "Contact") =~ "<sip:600@[::1]:"
    assert {:registered, %{expires: 60}} = event
  end

  test "IPv6 literal spelling does not change a binding" do
    assert Sipper.BindingGrant.matches?("sip:a@[0:0:0:0:0:0:0:1]:5090", "sip:a@[::1]:5090")
  end

  @spec register((Message.t() -> Message.t() | nil)) :: {pid(), Sipper.Binding.t()}
  defp register(handler) do
    peer = Peer.start(handler)

    {:ok, ua} =
      Sipper.Account.start_link(
        [
          account: [
            aor: "sip:600@127.0.0.1",
            registrar: "sip:127.0.0.1:#{peer.port}",
            next_hop: {peer.ip, peer.port},
            t1: 20
          ]
        ],
        fn _name, _type -> {:error, :nodata} end
      )

    {:ok, binding} = Sipper.register(ua, expires: 60)
    {ua, binding}
  end

  @spec contact(Message.t()) :: binary()
  defp contact(request) do
    request |> Message.get("Contact") |> String.replace(~r/;expires=\d+/i, "")
  end
end
