defmodule Sipper.Test.DNS do
  @moduledoc """
  Deterministic authoritative DNS fixture for discovery tests.

  Serves NAPTR, SRV, A and AAAA records on an ephemeral loopback UDP and TCP
  port and records every question and transport. Answers NOERROR with an empty
  answer section when the name exists but the requested type does not, and
  NXDOMAIN when the name is unknown. With `truncate_udp: true`, every UDP
  response sets the TC bit so a resolver must requery over TCP. No public
  resolver is contacted.
  """

  use GenServer

  @type rr_type :: :naptr | :srv | :a | :aaaa
  @type zrecord ::
          {:naptr, non_neg_integer(), non_neg_integer(), binary(), binary(), binary(), binary()}
          | {:srv, non_neg_integer(), non_neg_integer(), :inet.port_number(), binary()}
          | {:a, :inet.ip4_address()}
          | {:aaaa, :inet.ip6_address()}
  @type zone :: %{{binary(), rr_type()} => [zrecord()]}
  @type question :: {binary(), rr_type()}
  @type transport :: :udp | :tcp
  @type t :: pid()

  @spec start_link(zone(), keyword()) :: GenServer.on_start()
  def start_link(zone, opts \\ []) when is_map(zone) do
    GenServer.start_link(__MODULE__, {zone, opts})
  end

  @spec address(t()) :: {:inet.ip_address(), :inet.port_number()}
  def address(server), do: GenServer.call(server, :address)

  @spec queries(t()) :: [question()]
  def queries(server), do: GenServer.call(server, :queries)

  @spec query_log(t()) :: [{transport(), binary(), rr_type()}]
  def query_log(server), do: GenServer.call(server, :query_log)

  @impl true
  @spec init({zone(), keyword()}) :: {:ok, map()}
  def init({zone, opts}) do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: true, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(socket)

    {:ok, listen} =
      :gen_tcp.listen(port, [
        :binary,
        active: false,
        packet: :raw,
        reuseaddr: true,
        ip: {127, 0, 0, 1}
      ])

    server = self()
    spawn_link(fn -> tcp_accept(listen, server) end)

    {:ok,
     %{
       socket: socket,
       listen: listen,
       address: {{127, 0, 0, 1}, port},
       zone: zone,
       truncate_udp?: Keyword.get(opts, :truncate_udp, false),
       queries: [],
       query_log: []
     }}
  end

  @impl true
  @spec handle_call(term(), GenServer.from(), map()) :: {:reply, term(), map()}
  def handle_call(:address, _from, state), do: {:reply, state.address, state}
  def handle_call(:queries, _from, state), do: {:reply, Enum.reverse(state.queries), state}

  def handle_call(:query_log, _from, state),
    do: {:reply, Enum.reverse(state.query_log), state}

  def handle_call({:resolve, packet, transport}, _from, state) do
    {response, state} = resolve(packet, transport, state)
    {:reply, response, state}
  end

  @impl true
  @spec handle_info(term(), map()) :: {:noreply, map()}
  def handle_info({:udp, socket, ip, port, packet}, %{socket: socket} = state) do
    {response, state} = resolve(packet, :udp, state)
    if response, do: :gen_udp.send(state.socket, ip, port, response)
    {:noreply, state}
  end

  def handle_info(_message, state), do: {:noreply, state}

  @spec resolve(binary(), transport(), map()) :: {binary() | nil, map()}
  defp resolve(packet, transport, state) do
    case :inet_dns.decode(packet) do
      {:ok, {:dns_rec, header, questions, _an, _ns, _ar}} ->
        answers = Enum.map(questions, &answer(&1, state.zone))
        records = Enum.flat_map(answers, &elem(&1, 0))
        rcode = if Enum.any?(answers, &(elem(&1, 1) == :nxdomain)), do: 3, else: 0
        response = build(header, questions, records, rcode, transport, state)
        {response, log_queries(questions, transport, state)}

      _other ->
        {nil, state}
    end
  end

  @spec build(tuple(), list(), list(), integer(), transport(), map()) :: binary()
  defp build(header, questions, answers, rcode, transport, state) do
    truncated? = transport == :udp and state.truncate_udp?

    header =
      header
      |> put_elem(2, true)
      |> put_elem(4, true)
      |> put_elem(5, truncated?)
      |> put_elem(7, false)
      |> put_elem(9, rcode)

    answers = if truncated?, do: [], else: answers
    :inet_dns.encode({:dns_rec, header, questions, answers, [], []})
  end

  @spec log_queries(list(), transport(), map()) :: map()
  defp log_queries(questions, transport, state) do
    entries = Enum.map(questions, &{transport, to_string(elem(&1, 1)), elem(&1, 2)})
    simple = Enum.map(entries, fn {_transport, name, type} -> {name, type} end)

    %{
      state
      | queries: Enum.reverse(simple) ++ state.queries,
        query_log: Enum.reverse(entries) ++ state.query_log
    }
  end

  @spec answer(tuple(), zone()) :: {[tuple()], :ok | :nxdomain}
  defp answer({:dns_query, name, type, class, _unicast}, zone) do
    domain = normalize(name)
    key = {domain, type}

    cond do
      Map.has_key?(zone, key) ->
        {Enum.map(Map.fetch!(zone, key), &rr(domain, type, class, &1)), :ok}

      name_exists?(zone, domain) ->
        {[], :ok}

      true ->
        {[], :nxdomain}
    end
  end

  @spec name_exists?(zone(), binary()) :: boolean()
  defp name_exists?(zone, domain) do
    Enum.any?(Map.keys(zone), fn {name, _type} ->
      name == domain or String.ends_with?(name, "." <> domain)
    end)
  end

  @spec rr(binary(), rr_type(), atom(), zrecord()) :: tuple()
  defp rr(domain, type, class, record) do
    {:dns_rr, to_charlist(domain), type, class, 0, 60, data(type, record), :undefined, ~c"",
     false}
  end

  @spec data(rr_type(), zrecord()) :: tuple()
  defp data(:naptr, {:naptr, order, preference, flags, service, regexp, replacement}) do
    {order, preference, to_charlist(flags), to_charlist(service), to_charlist(regexp),
     to_charlist(replacement)}
  end

  defp data(:srv, {:srv, priority, weight, port, target}),
    do: {priority, weight, port, to_charlist(target)}

  defp data(:a, {:a, ip}), do: ip
  defp data(:aaaa, {:aaaa, ip}), do: ip

  @spec normalize(charlist()) :: binary()
  defp normalize(name), do: name |> to_string() |> String.trim_trailing(".") |> String.downcase()

  @spec tcp_accept(port(), pid()) :: :ok
  defp tcp_accept(listen, server) do
    case :gen_tcp.accept(listen) do
      {:ok, socket} ->
        spawn(fn -> tcp_serve(socket, server) end)
        tcp_accept(listen, server)

      {:error, :closed} ->
        :ok

      {:error, _reason} ->
        tcp_accept(listen, server)
    end
  end

  @spec tcp_serve(port(), pid()) :: :ok
  defp tcp_serve(socket, server) do
    with {:ok, <<length::16>>} <- :gen_tcp.recv(socket, 2, 2_000),
         {:ok, packet} <- :gen_tcp.recv(socket, length, 2_000),
         response when is_binary(response) <- GenServer.call(server, {:resolve, packet, :tcp}) do
      :gen_tcp.send(socket, <<byte_size(response)::16, response::binary>>)
    end

    :gen_tcp.close(socket)
  end
end
