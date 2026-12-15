defmodule Sipper.Protocol.UDPBindTest do
  use ExUnit.Case, async: false

  alias Sipper.{Endpoint, Error}

  @opts [ip: {127, 0, 0, 1}, account: [aor: "sip:600@127.0.0.1"]]

  test "independent accounts cannot share a live UDP binding" do
    {:ok, first} = Sipper.start_link(@opts)
    port = Endpoint.local_port(:sys.get_state(first).endpoint)
    {:ok, second} = Sipper.start_link(@opts)
    refute Endpoint.local_port(:sys.get_state(second).endpoint) == port

    assert {:error, %Error{kind: :unreachable_bind, stage: :admit}} =
             Sipper.start_link([port: port] ++ @opts)

    assert :ok = Sipper.close(first)
    assert {:ok, replacement} = Sipper.start_link([port: port] ++ @opts)
    assert :ok = Sipper.close(replacement)
    assert :ok = Sipper.close(second)
  end

  test "failed discovery startup releases the UDP listener when TCP cannot bind" do
    ip = {127, 0, 0, 1}
    {listener, port} = reserve_tcp(ip, 5)
    opts = [ip: ip, port: port, account: [aor: "sip:600@127.0.0.1", routing: :rfc3263]]
    assert {:error, %Error{kind: :unreachable_bind, stage: :admit}} = Sipper.start_link(opts)
    assert {:ok, socket} = :gen_udp.open(port, ip: ip, active: false)
    :gen_udp.close(socket)
    :gen_tcp.close(listener)
  end

  @spec reserve_tcp(:inet.ip_address(), non_neg_integer()) ::
          {:gen_tcp.socket(), :inet.port_number()}
  defp reserve_tcp(_ip, 0), do: flunk("no free TCP and UDP port pair")

  defp reserve_tcp(ip, remaining) do
    {:ok, udp} = :gen_udp.open(0, ip: ip, active: false)
    {:ok, port} = :inet.port(udp)
    result = :gen_tcp.listen(port, ip: ip, active: false)
    :gen_udp.close(udp)

    case result do
      {:ok, listener} -> {listener, port}
      {:error, :eaddrinuse} -> reserve_tcp(ip, remaining - 1)
    end
  end
end
