defmodule Sipper.RegistrationRoute do
  @moduledoc false
  alias Sipper.{Address, Credential, Message, Outbound, SecureRoute, URI}

  @type t :: %{
          optional(:retry) => boolean(),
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
          identities: :ets.tid(),
          registered_contact: binary(),
          gruu: Sipper.Gruu.t() | nil,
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
         true <- uri.scheme == "sip" or transport == :tls do
      names = Enum.map(uri.params, fn {name, _} -> Message.ascii_downcase(name) end)

      "lr" in names and "method" not in names and "ttl" not in names and
        not Enum.any?(names, &String.contains?(&1, "%"))
    else
      _ -> false
    end
  end

  # RFC 5630 §5.1.1 and RFC 3261 §8.1.1.8 apply to the first
  # preloaded Route as well as the Request-URI.
  @spec secure_contact?(t() | nil, boolean()) :: boolean()
  def secure_contact?(route, secure),
    do: requires_sips?(Enum.map(route[:headers] || [], &elem(&1, 1)), secure)

  @spec requires_sips?([binary()], boolean()) :: boolean()
  def requires_sips?(rows, secure), do: SecureRoute.secure_contact?(secure, secure_top?(rows))

  @spec secure_top?([binary()]) :: boolean()
  defp secure_top?([]), do: false

  defp secure_top?([row | _]) do
    first = row |> Address.split_list() |> hd() |> Address.parse()
    first.uri.scheme == "sips"
  end

  @spec initial_headers(t() | nil, boolean(), binary()) :: [{binary(), binary()}]
  def initial_headers(_, false, _), do: []

  def initial_headers(route, true, target) do
    supported = [{"Supported", "outbound"}, {"Supported", "path"}]
    secure = match?(%URI{scheme: "sips"}, URI.parse(target))
    rows = if route, do: route.headers, else: []

    supported ++
      Enum.map(rows, fn {name, row} ->
        {name, row |> Address.split_list() |> Enum.map_join(",", &convert(&1, secure))}
      end)
  end

  # Only the scheme inside name-addr changes. Keep quoted display names,
  # URI parameters and header parameters byte-for-byte.
  @spec convert(binary(), boolean()) :: binary()
  defp convert(entry, secure) do
    {display, uri, suffix} = Address.angle_brackets(entry)
    [scheme, rest] = :binary.split(uri, ":")
    display <> "<" <> Outbound.route_scheme(secure, scheme) <> ":" <> rest <> ">" <> suffix
  end

  @spec retry(t() | nil) :: t() | nil
  def retry(nil), do: nil
  def retry(route), do: Map.put(route, :retry, true)

  @spec live?(t()) :: boolean()
  def live?(route) do
    retry = route[:retry] == true

    deadline =
      Outbound.lease_deadline(retry, route.deadline, :atomics.get(route.physical_guard, 2))

    :atomics.get(route.physical_guard, 1) == 0 and :atomics.get(route.stop, 1) == 0 and
      (retry or :atomics.get(route.guard, 1) == 0) and
      System.monotonic_time(:millisecond) < deadline and Process.alive?(route.owner)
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
