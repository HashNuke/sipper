defmodule Sipper.TestLoopbackPeer do
  @moduledoc """
  Minimal UDP SIP responder for protocol tests.

  The handler receives a parsed request and returns one of:

    * a `Sipper.Message` response
    * `{:reply, message, new_handler}`
    * `nil` to stay silent

  The peer records every received request so tests can assert on ordering.
  """

  alias Sipper.Message

  @type handler ::
          (Sipper.Message.t() ->
             nil
             | Sipper.Message.t()
             | {:raw, binary()}
             | {:replies, [Sipper.Message.t() | {:raw, binary()}]}
             | {:replies, [Sipper.Message.t() | {:raw, binary()}], handler()}
             | {:reply, Sipper.Message.t() | nil, handler()})

  @type t :: %__MODULE__{
          pid: pid(),
          socket: port(),
          port: :inet.port_number(),
          ip: :inet.ip_address()
        }

  defstruct [:pid, :socket, :port, :ip]

  @doc """
  Starts a loopback UDP peer. The handler is a one-argument function or a
  `{module, state}` pair whose module implements `handle_request/2`.
  """
  @spec start(handler() | {module(), term()}, keyword()) :: t()
  def start(handler, opts \\ []) do
    ip = Keyword.get(opts, :ip, {127, 0, 0, 1})
    {:ok, socket} = :gen_udp.open(0, [:binary, active: false, ip: ip, reuseaddr: true])
    {:ok, port} = :inet.port(socket)
    owner = self()
    pid = spawn_link(fn -> loop(socket, handler, owner, []) end)
    %__MODULE__{pid: pid, socket: socket, port: port, ip: ip}
  end

  @spec requests(t()) :: [Sipper.Message.t()]
  def requests(%__MODULE__{pid: pid}) do
    ref = make_ref()
    send(pid, {:requests, self(), ref})

    receive do
      {^ref, requests} -> requests
    after
      1_000 -> []
    end
  end

  @spec send_message(t(), Sipper.Message.t() | {:raw, binary()}) :: :ok | {:error, :timeout}
  def send_message(%__MODULE__{pid: pid}, message) do
    ref = make_ref()
    send(pid, {:send, message, self(), ref})

    receive do
      {^ref, :ok} -> :ok
    after
      1_000 -> {:error, :timeout}
    end
  end

  @spec stop(t()) :: :ok
  def stop(%__MODULE__{pid: pid, socket: socket}) do
    send(pid, :stop)
    :gen_udp.close(socket)
    :ok
  end

  @spec loop(:gen_udp.socket(), handler() | {module(), term()}, pid(), [Sipper.Message.t()]) ::
          :ok
  defp loop(socket, handler, owner, requests) do
    receive do
      :stop ->
        :ok

      {:requests, from, ref} ->
        send(from, {ref, Enum.reverse(requests)})
        {handler, requests} = drain(socket, handler, requests)
        loop(socket, handler, owner, requests)

      {:send, message, from, ref} ->
        case Process.get(:sipper_loopback_last_source) do
          {ip, port} -> send_reply(socket, ip, port, message)
          nil -> :ok
        end

        send(from, {ref, :ok})
        loop(socket, handler, owner, requests)

      {:udp, ^socket, ip, port, data} ->
        Process.put(:sipper_loopback_last_source, {ip, port})
        request = Message.parse!(data, framing: :datagram)
        {reply, handler} = dispatch(handler, request)
        send_reply(socket, ip, port, reply)
        loop(socket, handler, owner, [request | requests])
    after
      50 ->
        case :gen_udp.recv(socket, 0, 0) do
          {:ok, {ip, port, data}} ->
            Process.put(:sipper_loopback_last_source, {ip, port})
            request = Message.parse!(data, framing: :datagram)
            {reply, handler} = dispatch(handler, request)
            send_reply(socket, ip, port, reply)
            loop(socket, handler, owner, [request | requests])

          {:error, :timeout} ->
            loop(socket, handler, owner, requests)
        end
    end
  end

  @spec send_reply(:gen_udp.socket(), :inet.ip_address(), :inet.port_number(), term()) ::
          :ok | {:error, term()}
  @spec drain(:gen_udp.socket(), handler() | {module(), term()}, [Sipper.Message.t()]) ::
          {handler() | {module(), term()}, [Sipper.Message.t()]}
  defp drain(socket, handler, requests) do
    case :gen_udp.recv(socket, 0, 0) do
      {:ok, {ip, port, data}} ->
        Process.put(:sipper_loopback_last_source, {ip, port})
        request = Message.parse!(data, framing: :datagram)
        {reply, handler} = dispatch(handler, request)
        send_reply(socket, ip, port, reply)
        drain(socket, handler, [request | requests])

      {:error, :timeout} ->
        {handler, requests}

      {:error, _reason} ->
        {handler, requests}
    end
  end

  @spec send_reply(:gen_udp.socket(), :inet.ip_address(), :inet.port_number(), term()) ::
          :ok | {:error, term()}
  defp send_reply(_socket, _ip, _port, nil), do: :ok

  @spec send_reply(:gen_udp.socket(), :inet.ip_address(), :inet.port_number(), term()) ::
          :ok | {:error, term()}
  defp send_reply(socket, ip, port, {:raw, bytes}) when is_binary(bytes) do
    :gen_udp.send(socket, ip, port, bytes)
  end

  @spec send_reply(:gen_udp.socket(), :inet.ip_address(), :inet.port_number(), term()) ::
          :ok | {:error, term()}
  defp send_reply(socket, ip, port, {:replies, replies}) when is_list(replies) do
    Enum.each(replies, &send_reply(socket, ip, port, &1))
  end

  @spec send_reply(:gen_udp.socket(), :inet.ip_address(), :inet.port_number(), term()) ::
          :ok | {:error, term()}
  defp send_reply(socket, ip, port, %Message{} = message) do
    :gen_udp.send(socket, ip, port, Message.encode(message))
  end

  @spec dispatch(handler() | {module(), term()}, Sipper.Message.t()) ::
          {term(), handler() | {module(), term()}}
  defp dispatch(fun, request) when is_function(fun, 1) do
    case fun.(request) do
      {:reply, reply, next} -> {reply, next}
      {:replies, replies, next} -> {{:replies, replies}, next}
      reply -> {reply, fun}
    end
  end

  @spec dispatch(handler() | {module(), term()}, Sipper.Message.t()) ::
          {term(), handler() | {module(), term()}}
  defp dispatch({module, state}, request) do
    {reply, state} = module.handle_request(request, state)
    {reply, {module, state}}
  end

  @spec response(Sipper.Message.t(), integer(), binary(), [{binary(), binary()}]) ::
          Sipper.Message.t()
  def response(request, status, reason, extra_headers \\ []) do
    Message.response(request, status, reason, extra_headers)
  end
end
