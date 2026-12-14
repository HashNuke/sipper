defmodule Sipper.Protocol.OutboundTest do
  use ExUnit.Case, async: true

  alias Sipper.Outbound

  test "reg-id and instance identifiers are validated" do
    assert Outbound.valid_reg_id?(1)
    assert Outbound.valid_reg_id?(2_147_483_647)
    refute Outbound.valid_reg_id?(0)
    refute Outbound.valid_reg_id?(2_147_483_648)
    refute Outbound.valid_reg_id?("1")

    assert Outbound.valid_instance_id?("urn:uuid:0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab")
    refute Outbound.valid_instance_id?("0b7c9f5e-1a2b-4c3d-8e9f-0123456789ab")
    refute Outbound.valid_instance_id?("urn:uuid:not-a-uuid")
  end

  test "UDP uses STUN and streams use CRLF without a Flow-Timer" do
    assert {:stun, 24_000} = Outbound.keepalive(:udp, nil, fn _ -> 0 end)
    assert {:stun, 29_000} = Outbound.keepalive(:udp, nil, fn _ -> 5 end)
    assert {:crlf, 96_000} = Outbound.keepalive(:tcp, nil, fn _ -> 0 end)
    assert {:crlf, 120_000} = Outbound.keepalive(:tls, nil, fn _ -> 24 end)
  end

  test "a Flow-Timer uses 80 to 100 percent" do
    assert {:stun, 96_000} = Outbound.keepalive(:udp, 120, fn _ -> 0 end)
    assert {:stun, 120_000} = Outbound.keepalive(:udp, 120, fn _ -> 24 end)
    assert {:crlf, 96_000} = Outbound.keepalive(:tcp, 120, fn _ -> 0 end)
  end

  test "recovery uses the all-failed and surviving-sibling bases" do
    assert 15_000 = Outbound.recovery_delay(true, 0, fn _ -> 0 end)
    assert 30_000 = Outbound.recovery_delay(true, 0, fn _ -> 15 end)
    assert 45_000 = Outbound.recovery_delay(false, 0, fn _ -> 0 end)
    assert 240_000 = Outbound.recovery_delay(true, 3, fn _ -> 120 end)
  end

  test "a stale disconnect cannot clear the replacement flow" do
    old = generation(:old)
    live = generation(:live)

    flows = [
      %{
        id: 1,
        uri: "sip:edge1.example.test",
        transport: :udp,
        state: :up,
        failures: 0,
        generation: old
      },
      %{
        id: 2,
        uri: "sip:edge2.example.test",
        transport: :udp,
        state: :up,
        failures: 0,
        generation: live
      }
    ]

    [first, second] = Outbound.apply_disconnect(flows, 2, old)
    assert first.state == :up
    assert second.state == :up

    [first, second] = Outbound.apply_disconnect(flows, 2, live)
    assert first.state == :up
    assert second.state == :down
    assert second.failures == 1
    assert Outbound.sibling_up?([first, second])
  end

  defp generation(_name), do: make_ref()

  test "short Flow-Timer bounds retain fractional seconds" do
    assert {:stun, 800} = Outbound.keepalive(:udp, 1, fn _ -> 0 end)
    assert {:stun, 1000} = Outbound.keepalive(:udp, 1, fn high -> high end)
    assert {:crlf, 2400} = Outbound.keepalive(:tcp, 3, fn _ -> 0 end)
  end
end
