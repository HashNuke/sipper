defmodule Sipper.RegistrationRoute do
  @moduledoc false
  alias Sipper.{Address, Credential, Message, Outbound, SecureRoute, URI}

  @type t :: %{
          endpoint: pid(),
          owner: pid(),
          stop: reference(),
          guard: reference(),
          physical_guard: reference(),
          deadline: integer(),
          transport: Sipper.Account.transport(),
          destination: {:inet.ip_address(), :inet.port_number()},
          reference: binary() | nil,
          socket: Sipper.StreamProbe.socket() | nil,
          headers: [{binary(), binary()}]
        }

  # RFC 3608 §6.1. Preserve all rows in wire order. An unsupported
  # preloaded set is optional and cannot be shortened to a different route.
  @spec headers([binary()], Sipper.Account.transport()) :: [{binary(), binary()}]
  def headers(rows, transport) do
    entries = Enum.flat_map(rows, &Address.split_list/1)
    if Enum.all?(entries, &allowed?(&1, transport)), do: Enum.map(rows, &{"Route", &1}), else: []
  end

  @spec allowed?(binary(), Sipper.Account.transport()) :: boolean()
  defp allowed?(entry, transport) do
    entry = Message.trim_ows(entry)

    with true <- Address.route_entry?(entry),
         %Address{uri: %URI{} = uri} <- Address.parse(entry),
         true <- Credential.strict_host?(uri.host) and SecureRoute.supports_hop?(uri, transport),
         true <- uri.scheme == "sips" == (transport == :tls) do
      names = Enum.map(uri.params, fn {name, _} -> Message.ascii_downcase(name) end)
      "lr" in names and "ttl" not in names and not Enum.any?(names, &String.contains?(&1, "%"))
    else
      _ -> false
    end
  end

  @spec initial_headers(t() | nil, boolean()) :: [{binary(), binary()}]
  def initial_headers(_, false), do: []
  def initial_headers(nil, true), do: [{"Supported", "outbound"}]
  def initial_headers(route, true), do: [{"Supported", "outbound"} | route.headers]

  @spec live?(t()) :: boolean()
  def live?(route) do
    :atomics.get(route.physical_guard, 1) == 0 and :atomics.get(route.stop, 1) == 0 and
      :atomics.get(route.guard, 1) == 0 and
      System.monotonic_time(:millisecond) < route.deadline and Process.alive?(route.owner)
  end

  @spec select([t()], map(), binary() | nil) :: t() | nil
  def select(routes, candidate, reference) do
    Enum.find(routes, fn route ->
      matched =
        candidate.transport == route.transport and
          {candidate.address, candidate.port} == route.destination

      Outbound.reuse?(live?(route), matched, route.reference == reference)
    end)
  end

  @spec writable(t() | nil, :new | :retransmit, boolean()) :: :ok | {:error, :transport}
  def writable(nil, _, _), do: :ok

  def writable(route, kind, same_socket) do
    if Outbound.write?(
         kind,
         live?(route),
         same_socket and :atomics.get(route.physical_guard, 1) == 0
       ), do: :ok, else: {:error, :transport}
  end
end
