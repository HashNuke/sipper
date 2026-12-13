defmodule Sipper.Test.DNS do
  @moduledoc """
  Deterministic authoritative DNS fixture for discovery tests.

  Serves NAPTR, SRV, A and AAAA records on an ephemeral loopback UDP port,
  listening on the same port for TCP, and records every question with the
  transport so a test can compare the query order and the UDP-to-TCP requery
  with the next-hop sockets. It answers NOERROR with an empty answer section
  when the name exists but the requested type does not, and NXDOMAIN when the
  name is unknown. An optional `truncate: true` sets the TC bit on UDP answers
  so the resolver has to requery over TCP. No public resolver is contacted.
  """

  use GenServer

  @type rr_type :: :naptr | :srv | :a | :aaaa | :cname
  @type zrecord ::
          {:naptr, non_neg_integer(), non_neg_integer(), binary(), binary(), binary(), binary()}
          | {:srv, non_neg_integer(), non_neg_integer(), :inet.port_number(), binary()}
          | {:a, :inet.ip4_address()}
          | {:aaaa, :inet.ip6_address()}
          | {:cname, binary()}
          | {:cname, binary(), non_neg_integer()}
  @type zone :: %{{binary(), rr_type()} => [zrecord()]}
  @type question :: {binary(), rr_type()}
  @type t :: pid()

  @spec start_link(zone(), keyword()) :: GenServer.on_start()
  def start_link(zone, opts \\ []) when is_map(zone) and is_list(opts) do
    GenServer.start_link(__MODULE__, {zone, opts})
  end

  @spec address(t()) :: {:inet.ip_address(), :inet.port_number()}
  def address(server), do: GenServer.call(server, :address)

  @spec queries(t()) :: [question()]
  def queries(server), do: GenServer.call(server, :queries)

  @spec query_log(t()) :: [{:udp | :tcp, binary(), rr_type()}]
  def query_log(server), do: GenServer.call(server, :query_log)

  @spec put_zone(t(), zone()) :: :ok
  def put_zone(server, zone) when is_map(zone) do
    GenServer.call(server, {:put_zone, zone})
  end

  @spec stop(t()) :: :ok
  def stop(server), do: GenServer.stop(server)

  @impl true
  @spec init({zone(), keyword()}) :: {:ok, map()}
  def init({zone, opts}) do
    {socket, listen, port} = open_sockets()
    server = self()
    acceptor = spawn_link(fn -> accept_loop(server, listen) end)

    {:ok,
     %{
       socket: socket,
       listen: listen,
       acceptor: acceptor,
       address: {{127, 0, 0, 1}, port},
       zone: zone,
       extra: Keyword.get(opts, :extra, []),
       additional: Keyword.get(opts, :additional, []),
       truncate: Keyword.get(opts, :truncate, false),
       queries: [],
       log: []
     }}
  end

  @spec open_sockets() :: {:gen_udp.socket(), :gen_tcp.socket(), :inet.port_number()}
  defp open_sockets do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: true, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(socket)

    case :gen_tcp.listen(port, [:binary, active: false, reuseaddr: true, ip: {127, 0, 0, 1}]) do
      {:ok, listen} ->
        {socket, listen, port}

      {:error, _reason} ->
        :gen_udp.close(socket)
        open_sockets()
    end
  end

  @impl true
  @spec handle_call(term(), GenServer.from(), map()) :: {:reply, term(), map()}
  def handle_call(:address, _from, state), do: {:reply, state.address, state}
  def handle_call(:queries, _from, state), do: {:reply, Enum.reverse(state.queries), state}
  def handle_call(:query_log, _from, state), do: {:reply, Enum.reverse(state.log), state}

  def handle_call({:dns_tcp, packet}, _from, state) do
    case :inet_dns.decode(packet) do
      {:ok, message} ->
        {reply, logged} = response(message, state, false, :tcp)
        {:reply, reply, %{state | log: logged ++ state.log}}

      _other ->
        {:reply, <<>>, state}
    end
  end

  def handle_call({:put_zone, zone}, _from, state) do
    {:reply, :ok, %{state | zone: zone}}
  end

  @impl true
  @spec handle_info(term(), map()) :: {:noreply, map()}
  def handle_info({:udp, socket, ip, port, packet}, %{socket: socket} = state) do
    case :inet_dns.decode(packet) do
      {:ok, message} ->
        {reply, logged} = response(message, state, state.truncate, :udp)

        :gen_udp.send(socket, ip, port, reply)

        names = Enum.map(logged, fn {_transport, name, type} -> {name, type} end)
        {:noreply, %{state | queries: names ++ state.queries, log: logged ++ state.log}}

      _other ->
        {:noreply, state}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @spec response(tuple(), map(), boolean(), :udp | :tcp) ::
          {binary(), [{:udp | :tcp, binary(), rr_type()}]}
  defp response({:dns_rec, header, questions, _an, _ns, _ar}, state, truncate?, transport) do
    responses = Enum.map(questions, &answer(&1, state.zone))

    answers =
      if truncate? do
        []
      else
        Enum.flat_map(responses, &elem(&1, 0)) ++ extras(state.extra)
      end

    rcode = if Enum.any?(responses, &(elem(&1, 1) == :nxdomain)), do: 3, else: 0

    response_header =
      header
      |> put_elem(2, true)
      |> put_elem(4, true)
      |> put_elem(5, truncate?)
      |> put_elem(7, false)
      |> put_elem(9, rcode)

    additional = if truncate?, do: [], else: extras(state.additional)
    body = {:dns_rec, response_header, questions, answers, [], additional}
    logged = Enum.map(questions, &{transport, to_string(elem(&1, 1)), elem(&1, 2)})
    {:inet_dns.encode(body), logged}
  end

  @spec extras([{binary(), rr_type(), zrecord()}]) :: [tuple()]
  defp extras(records) do
    Enum.map(records, fn {owner, type, record} -> rr(owner, type, :in, record) end)
  end

  @spec accept_loop(pid(), :gen_tcp.socket()) :: :ok
  defp accept_loop(server, listen) do
    case :gen_tcp.accept(listen) do
      {:ok, socket} ->
        handler = spawn(fn -> serve_tcp(server, socket) end)
        :gen_tcp.controlling_process(socket, handler)
        accept_loop(server, listen)

      {:error, _reason} ->
        :ok
    end
  end

  @spec serve_tcp(pid(), :gen_tcp.socket()) :: :ok
  defp serve_tcp(server, socket) do
    with {:ok, <<length::16>>} <- :gen_tcp.recv(socket, 2, 1_000),
         {:ok, packet} <- :gen_tcp.recv(socket, length, 1_000) do
      reply = GenServer.call(server, {:dns_tcp, packet})

      if reply != <<>> do
        :gen_tcp.send(socket, <<byte_size(reply)::16, reply::binary>>)
      end
    end

    :gen_tcp.close(socket)
  end

  @spec answer(tuple(), zone()) :: {[tuple()], :ok | :nxdomain}
  defp answer({:dns_query, name, type, class, _unicast}, zone) do
    domain = normalize(name)
    key = {domain, type}

    cond do
      Map.has_key?(zone, key) ->
        records =
          zone
          |> Map.fetch!(key)
          |> Enum.map(&rr(domain, type, class, &1))

        {records, :ok}

      Map.has_key?(zone, {domain, :cname}) ->
        aliases = Map.fetch!(zone, {domain, :cname})
        {Enum.map(aliases, &rr(domain, :cname, class, &1)), :ok}

      name_exists?(zone, domain) ->
        {[], :ok}

      true ->
        {[], :nxdomain}
    end
  end

  @spec name_exists?(zone(), binary()) :: boolean()
  defp name_exists?(zone, domain) do
    Enum.any?(Map.keys(zone), fn {name, _type} -> ancestor_or_same?(domain, name) end)
  end

  # RFC 4592 section 2.2.2 and RFC 2308 section 2.2: an empty nonterminal
  # exists when a longer owner name exists below it. Querying that ancestor
  # returns NOERROR with an empty answer, not NXDOMAIN.
  @spec ancestor_or_same?(binary(), binary()) :: boolean()
  defp ancestor_or_same?(domain, name) do
    domain == name or String.ends_with?(name, "." <> domain)
  end

  @spec rr(binary(), rr_type(), atom(), zrecord()) :: tuple()
  defp rr(domain, :cname, class, {:cname, target, ttl}) do
    rr(domain, :cname, class, {:cname, target}) |> put_elem(5, ttl)
  end

  defp rr(domain, type, class, record) do
    {:dns_rr, to_charlist(domain), type, class, 0, 60, data(type, record), :undefined, ~c"",
     false}
  end

  @spec data(rr_type(), zrecord()) :: tuple()
  defp data(:naptr, {:naptr, order, preference, flags, service, regexp, replacement}) do
    {order, preference, to_charlist(flags), to_charlist(service), to_charlist(regexp),
     to_charlist(replacement)}
  end

  defp data(:srv, {:srv, priority, weight, port, target}) do
    {priority, weight, port, to_charlist(target)}
  end

  defp data(:a, {:a, ip}), do: ip
  defp data(:aaaa, {:aaaa, ip}), do: ip
  defp data(:cname, {:cname, target}), do: to_charlist(target)

  @spec normalize(charlist()) :: binary()
  defp normalize(name) do
    name
    |> to_string()
    |> String.trim_trailing(".")
    |> String.downcase()
  end
end
