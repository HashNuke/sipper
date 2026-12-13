defmodule Sipper.Protocol.CallAdmissionTest do
  use ExUnit.Case, async: false

  alias Sipper.{Error, Message}
  alias Sipper.TestLoopbackPeer, as: Peer

  test "reject malformed Content-Type and duplicate call options before creating an INVITE" do
    peer = Peer.start(fn _ -> nil end)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {peer.ip, peer.port}])

    for value <- [
          "application/sdp\n",
          "application/sdp; x=\"a\rb\"",
          "application/sdp; x=\"a\0b\"",
          "application/sdp;\r\n x=abc",
          "application/sdp; x=\"unterminated",
          "application/sdp; x=\"a\x7Fb\"",
          "bad",
          42,
          nil
        ] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.call(ua, "sip:600@127.0.0.1", offer: "body", content_type: value)
    end

    for options <- [
          [offer: "a", offer: "b"],
          [offer: "a", setup_timeout: 50, setup_timeout: 1],
          [offer: "a", content_type: "application/sdp", content_type: "bad"]
        ] do
      assert {:error, %Error{kind: :invalid_option, stage: :admit}} =
               Sipper.call(ua, "sip:600@127.0.0.1", options)
    end

    refute_receive {:sipper_call, _, _}, 50
    assert Peer.requests(peer) == []
    assert :ok = Sipper.close(ua)
  end

  test "a valid parameterized Content-Type and opaque body survive serialization" do
    peer =
      Peer.start(fn request ->
        if request.method == "INVITE", do: Message.response(request, 486, "Busy Here")
      end)

    {:ok, ua} =
      Sipper.start_link(account: [aor: "sip:600@127.0.0.1", next_hop: {peer.ip, peer.port}])

    type = "application/sdp; charset=utf-8;\tx=\"a;b\\\"c\""
    body = <<0, 1, 13, 10, 255>>
    assert {:ok, call} = Sipper.call(ua, "sip:600@127.0.0.1", offer: body, content_type: type)
    assert_receive {:sipper_call, ^call, {:ended, _, _}}, 2_000
    invite = Enum.find(Peer.requests(peer), &(&1.method == "INVITE"))
    assert Message.get(invite, "Content-Type") == type
    assert Message.body(invite) == body
    assert :ok = Sipper.close(ua)
  end
end
