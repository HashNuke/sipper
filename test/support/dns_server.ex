defmodule Sipper.Test.DNS do
  @moduledoc """
  Deterministic authoritative DNS fixture for discovery tests.

  Serves NAPTR, SRV, A and AAAA records on an ephemeral loopback UDP port and
  records every question so a test can compare the query order with the
  next-hop sockets. It answers NOERROR with an empty answer section when the
  name exists but the requested type does not, and NXDOMAIN when the name is
  unknown. No public resolver is contacted.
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
  @type t :: pid()

  @spec start_link(zone()) :: GenServer.on_start()
  def start_link(zone) when is_map(zone) do
    GenServer.start_link(__MODULE__, zone)
  end

  @spec address(t()) :: {:inet.ip_address(), :inet.port_number()}
  def address(server), do: GenServer.call(server, :address)

  @spec queries(t()) :: [question()]
  def queries(server), do: GenServer.call(server, :queries)

  @spec put_zone(t(), zone()) :: :ok
  def put_zone(server, zone) when is_map(zone) do
    GenServer.call(server, {:put_zone, zone})
  end

  @spec stop(t()) :: :ok
  def stop(server), do: GenServer.stop(server)

  @impl true
  @spec init(zone()) :: {:ok, map()}
  def init(zone) do
    {:ok, socket} = :gen_udp.open(0, [:binary, active: true, ip: {127, 0, 0, 1}])
    {:ok, port} = :inet.port(socket)
    {:ok, %{socket: socket, address: {{127, 0, 0, 1}, port}, zone: zone, queries: []}}
  end

  @impl true
  @spec handle_call(term(), GenServer.from(), map()) :: {:reply, term(), map()}
  def handle_call(:address, _from, state), do: {:reply, state.address, state}
  def handle_call(:queries, _from, state), do: {:reply, Enum.reverse(state.queries), state}

  def handle_call({:put_zone, zone}, _from, state) do
    {:reply, :ok, %{state | zone: zone}}
  end

  @impl true
  @spec handle_info(term(), map()) :: {:noreply, map()}
  def handle_info({:udp, socket, ip, port, packet}, %{socket: socket} = state) do
    case :inet_dns.decode(packet) do
      {:ok, message} -> respond(message, {ip, port}, state)
      _other -> {:noreply, state}
    end
  end

  def handle_info(_message, state), do: {:noreply, state}

  @spec respond(tuple(), {:inet.ip_address(), :inet.port_number()}, map()) :: {:noreply, map()}
  defp respond({:dns_rec, header, questions, _an, _ns, _ar}, peer, state) do
    responses = Enum.map(questions, &answer(&1, state.zone))
    answers = Enum.flat_map(responses, &elem(&1, 0))
    rcode = if Enum.any?(responses, &(elem(&1, 1) == :nxdomain)), do: 3, else: 0

    response_header =
      header
      |> put_elem(2, true)
      |> put_elem(4, true)
      |> put_elem(7, false)
      |> put_elem(9, rcode)

    response = {:dns_rec, response_header, questions, answers, [], []}
    :gen_udp.send(state.socket, elem(peer, 0), elem(peer, 1), :inet_dns.encode(response))

    logged = Enum.map(questions, &{to_string(&1 |> elem(1)), elem(&1, 2)})
    {:noreply, %{state | queries: logged ++ state.queries}}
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

  @spec normalize(charlist()) :: binary()
  defp normalize(name) do
    name
    |> to_string()
    |> String.trim_trailing(".")
    |> String.downcase()
  end
end
