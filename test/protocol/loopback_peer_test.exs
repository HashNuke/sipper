defmodule Sipper.Protocol.LoopbackPeerTest do
  use ExUnit.Case, async: true
  alias Sipper.TestLoopbackPeer, as: Peer

  test "another UDP endpoint cannot take over a live loopback responder's port" do
    peer = Peer.start(fn _ -> nil end)

    assert {:error, :eaddrinuse} =
             :gen_udp.open(peer.port, [:binary, active: false, ip: peer.ip, reuseaddr: true])
  end
end
