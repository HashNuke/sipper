defmodule Sipper.UdpDialogs do
  @moduledoc false
  alias Sipper.{Message, Outbound}

  @typep pin :: %{
           optional(:retiring) => reference(),
           socket: :gen_udp.socket(),
           port: :inet.port_number(),
           monitor: reference()
         }
  @type t :: %{optional(binary()) => pin()}

  # RFC 3261 §§9.1, 12, 17.1.1.3. All branches of one managed call
  # share its original UDP association through registration replacement.
  @spec pin(t(), map(), :gen_udp.socket(), :inet.port_number()) :: t()
  def pin(pins, %{managed_invite?: true, registered_route: route} = record, socket, port)
      when not is_nil(route) do
    id = Message.call_id(record.request)

    Map.put_new_lazy(pins, id, fn ->
      monitor = Process.monitor(record.pid, tag: {:udp_call, id})
      %{socket: socket, port: port, monitor: monitor}
    end)
  end

  # REFER has an independent Call-ID. Its lease ends with the last
  # NOTIFY server transaction, even if the original call has ended.
  def pin(pins, %{transfer?: true} = record, socket, port) do
    Map.put(pins, Message.call_id(record.request), %{
      socket: socket,
      port: port,
      monitor: record.ref
    })
  end

  def pin(pins, _, _, _), do: pins

  @spec accept?(t(), Message.t(), :gen_udp.socket(), :gen_udp.socket()) :: boolean()
  def accept?(pins, message, socket, current) do
    pin = pins[Message.call_id(message)]
    Outbound.receive_on?(socket == current, not is_nil(pin), pin[:socket] == socket)
  end

  @spec close_unused(t(), :gen_udp.socket()) :: :ok
  def close_unused(pins, socket) do
    unless Enum.any?(pins, fn {_, pin} -> pin.socket == socket end), do: :gen_udp.close(socket)
    :ok
  end

  @spec release(t(), binary(), reference(), :gen_udp.socket()) :: t()
  def release(pins, id, monitor, current) do
    case pins[id] do
      %{monitor: ^monitor, socket: socket} ->
        rest = Map.delete(pins, id)
        if socket != current, do: close_unused(rest, socket)
        rest

      _ ->
        pins
    end
  end
end
