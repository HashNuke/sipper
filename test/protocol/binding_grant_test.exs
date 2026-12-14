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
    assert error.kind == :invalid_expiry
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

  defp contact(request) do
    request |> Message.get("Contact") |> String.replace(~r/;expires=\d+/i, "")
  end
end
